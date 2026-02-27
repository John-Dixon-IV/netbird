package grpc

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// registerFakeProxy adds a fake proxy connection to the server's internal maps
// and returns the channel where messages will be received.
func registerFakeProxy(s *ProxyServiceServer, proxyID, clusterAddr string) chan *proto.GetMappingUpdateResponse {
	return registerFakeProxyWithCaps(s, proxyID, clusterAddr, nil)
}

// registerFakeProxyWithCaps adds a fake proxy connection with explicit capabilities.
func registerFakeProxyWithCaps(s *ProxyServiceServer, proxyID, clusterAddr string, caps *proto.ProxyCapabilities) chan *proto.GetMappingUpdateResponse {
	ch := make(chan *proto.GetMappingUpdateResponse, 10)
	conn := &proxyConnection{
		proxyID:      proxyID,
		address:      clusterAddr,
		capabilities: caps,
		sendChan:     ch,
	}
	s.connectedProxies.Store(proxyID, conn)

	proxySet, _ := s.clusterProxies.LoadOrStore(clusterAddr, &sync.Map{})
	proxySet.(*sync.Map).Store(proxyID, struct{}{})

	return ch
}

func drainChannel(ch chan *proto.GetMappingUpdateResponse) *proto.GetMappingUpdateResponse {
	select {
	case resp := <-ch:
		return resp
	case <-time.After(time.Second):
		return nil
	}
}

// drainMapping drains a single ProxyMapping from the channel.
func drainMapping(ch chan *proto.GetMappingUpdateResponse) *proto.ProxyMapping {
	select {
	case resp := <-ch:
		if len(resp.Mapping) > 0 {
			return resp.Mapping[0]
		}
		return nil
	case <-time.After(time.Second):
		return nil
	}
}

// drainPortMapping drains a single PortMappingUpdate from the channel.
func drainPortMapping(ch chan *proto.GetMappingUpdateResponse) *proto.PortMappingUpdate {
	select {
	case resp := <-ch:
		if len(resp.PortMapping) > 0 {
			return resp.PortMapping[0]
		}
		return nil
	case <-time.After(time.Second):
		return nil
	}
}

// drainEmpty checks if a channel has no message within timeout.
func drainEmpty(ch chan *proto.GetMappingUpdateResponse) bool {
	select {
	case <-ch:
		return false
	case <-time.After(100 * time.Millisecond):
		return true
	}
}

func TestSendServiceUpdateToCluster_UniqueTokensPerProxy(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"
	const numProxies = 3

	channels := make([]chan *proto.GetMappingUpdateResponse, numProxies)
	for i := range numProxies {
		id := "proxy-" + string(rune('a'+i))
		channels[i] = registerFakeProxy(s, id, cluster)
	}

	mapping := &proto.ProxyMapping{
		Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
		Id:        "service-1",
		AccountId: "account-1",
		Domain:    "test.example.com",
		Path: []*proto.PathMapping{
			{Path: "/", Target: "http://10.0.0.1:8080/"},
		},
	}

	update := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{mapping},
	}

	s.SendServiceUpdateToCluster(update, cluster)

	tokens := make([]string, numProxies)
	for i, ch := range channels {
		msg := drainMapping(ch)
		require.NotNil(t, msg, "proxy %d should receive a message", i)
		assert.Equal(t, mapping.Domain, msg.Domain)
		assert.Equal(t, mapping.Id, msg.Id)
		assert.NotEmpty(t, msg.AuthToken, "proxy %d should have a non-empty token", i)
		tokens[i] = msg.AuthToken
	}

	// All tokens must be unique
	tokenSet := make(map[string]struct{})
	for i, tok := range tokens {
		_, exists := tokenSet[tok]
		assert.False(t, exists, "proxy %d got duplicate token", i)
		tokenSet[tok] = struct{}{}
	}

	// Each token must be independently consumable
	for i, tok := range tokens {
		err := tokenStore.ValidateAndConsume(tok, "account-1", "service-1")
		assert.NoError(t, err, "proxy %d token should validate successfully", i)
	}
}

func TestSendServiceUpdateToCluster_DeleteNoToken(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"
	ch1 := registerFakeProxy(s, "proxy-a", cluster)
	ch2 := registerFakeProxy(s, "proxy-b", cluster)

	mapping := &proto.ProxyMapping{
		Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED,
		Id:        "service-1",
		AccountId: "account-1",
		Domain:    "test.example.com",
	}

	update := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{mapping},
	}

	s.SendServiceUpdateToCluster(update, cluster)

	msg1 := drainMapping(ch1)
	msg2 := drainMapping(ch2)
	require.NotNil(t, msg1)
	require.NotNil(t, msg2)

	// Delete operations should not generate tokens
	assert.Empty(t, msg1.AuthToken)
	assert.Empty(t, msg2.AuthToken)

	// No tokens should have been created
	assert.Equal(t, 0, tokenStore.GetTokenCount())
}

func TestSendServiceUpdate_UniqueTokensPerProxy(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	// Register proxies in different clusters (SendServiceUpdate broadcasts to all)
	ch1 := registerFakeProxy(s, "proxy-a", "cluster-a")
	ch2 := registerFakeProxy(s, "proxy-b", "cluster-b")

	mapping := &proto.ProxyMapping{
		Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
		Id:        "service-1",
		AccountId: "account-1",
		Domain:    "test.example.com",
	}

	update := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{mapping},
	}

	s.SendServiceUpdate(update)

	msg1 := drainMapping(ch1)
	msg2 := drainMapping(ch2)
	require.NotNil(t, msg1)
	require.NotNil(t, msg2)

	assert.NotEmpty(t, msg1.AuthToken)
	assert.NotEmpty(t, msg2.AuthToken)
	assert.NotEqual(t, msg1.AuthToken, msg2.AuthToken, "tokens must be unique per proxy")

	// Both tokens should validate
	assert.NoError(t, tokenStore.ValidateAndConsume(msg1.AuthToken, "account-1", "service-1"))
	assert.NoError(t, tokenStore.ValidateAndConsume(msg2.AuthToken, "account-1", "service-1"))
}

// generateState creates a state using the same format as GetOIDCURL.
func generateState(s *ProxyServiceServer, redirectURL string) string {
	nonce := make([]byte, 16)
	_, _ = rand.Read(nonce)
	nonceB64 := base64.URLEncoding.EncodeToString(nonce)

	payload := redirectURL + "|" + nonceB64
	hmacSum := s.generateHMAC(payload)
	return base64.URLEncoding.EncodeToString([]byte(redirectURL)) + "|" + nonceB64 + "|" + hmacSum
}

func TestOAuthState_NeverTheSame(t *testing.T) {
	s := &ProxyServiceServer{
		oidcConfig: ProxyOIDCConfig{
			HMACKey: []byte("test-hmac-key"),
		},
	}

	redirectURL := "https://app.example.com/callback"

	// Generate 100 states for the same redirect URL
	states := make(map[string]bool)
	for i := 0; i < 100; i++ {
		state := generateState(s, redirectURL)

		// State must have 3 parts: base64(url)|nonce|hmac
		parts := strings.Split(state, "|")
		require.Equal(t, 3, len(parts), "state must have 3 parts")

		// State must be unique
		require.False(t, states[state], "state %d is a duplicate", i)
		states[state] = true
	}
}

func TestValidateState_RejectsOldTwoPartFormat(t *testing.T) {
	s := &ProxyServiceServer{
		oidcConfig: ProxyOIDCConfig{
			HMACKey: []byte("test-hmac-key"),
		},
	}

	// Old format had only 2 parts: base64(url)|hmac
	s.pkceVerifiers.Store("base64url|hmac", pkceEntry{verifier: "test", createdAt: time.Now()})

	_, _, err := s.ValidateState("base64url|hmac")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid state format")
}

func TestValidateState_RejectsInvalidHMAC(t *testing.T) {
	s := &ProxyServiceServer{
		oidcConfig: ProxyOIDCConfig{
			HMACKey: []byte("test-hmac-key"),
		},
	}

	// Store with tampered HMAC
	s.pkceVerifiers.Store("dGVzdA==|nonce|wrong-hmac", pkceEntry{verifier: "test", createdAt: time.Now()})

	_, _, err := s.ValidateState("dGVzdA==|nonce|wrong-hmac")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid state signature")
}

func TestSendServiceUpdateToCluster_FiltersOnCapability(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"

	// Proxy A supports custom ports.
	chA := registerFakeProxyWithCaps(s, "proxy-a", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})
	// Proxy B does NOT support custom ports (shared cloud proxy).
	chB := registerFakeProxyWithCaps(s, "proxy-b", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: false})

	// TLS passthrough is SNI-routed on shared ports, so both proxies should receive it.
	tlsUpdate := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{{
			Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
			Id:        "service-tls",
			AccountId: "account-1",
			Domain:    "db.example.com",
			Tls:       &proto.TLSEndpoint{TargetAddress: "10.0.0.5:5432", ListenPort: 8443},
		}},
	}

	s.SendServiceUpdateToCluster(tlsUpdate, cluster)

	msgA := drainMapping(chA)
	msgB := drainMapping(chB)
	assert.NotNil(t, msgA, "proxy-a should receive TLS mapping")
	assert.NotNil(t, msgB, "proxy-b should receive TLS mapping (SNI-routed, no custom port needed)")

	// Send an HTTP mapping — both should receive it.
	httpUpdate := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{{
			Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
			Id:        "service-http",
			AccountId: "account-1",
			Domain:    "app.example.com",
			Path:      []*proto.PathMapping{{Path: "/", Target: "http://10.0.0.1:80"}},
		}},
	}

	s.SendServiceUpdateToCluster(httpUpdate, cluster)

	msgA = drainMapping(chA)
	msgB = drainMapping(chB)
	assert.NotNil(t, msgA, "proxy-a should receive HTTP mapping")
	assert.NotNil(t, msgB, "proxy-b should receive HTTP mapping")
}

func TestSendServiceUpdateToCluster_TLSNotFiltered(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"

	chShared := registerFakeProxyWithCaps(s, "proxy-shared", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: false})

	tlsUpdate := &proto.GetMappingUpdateResponse{
		Mapping: []*proto.ProxyMapping{{
			Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
			Id:        "service-tls",
			AccountId: "account-1",
			Domain:    "db.example.com",
			Tls:       &proto.TLSEndpoint{TargetAddress: "10.0.0.5:5432"},
		}},
	}

	s.SendServiceUpdateToCluster(tlsUpdate, cluster)

	msg := drainMapping(chShared)
	assert.NotNil(t, msg, "shared proxy should receive TLS mapping even without custom port support")
}

func TestGetAvailableClusters_ReportsCapabilities(t *testing.T) {
	s := &ProxyServiceServer{}

	// Cluster A: one proxy with custom ports, one without.
	registerFakeProxyWithCaps(s, "proxy-a1", "cluster-a.example.com", &proto.ProxyCapabilities{SupportsCustomPorts: true})
	registerFakeProxyWithCaps(s, "proxy-a2", "cluster-a.example.com", &proto.ProxyCapabilities{SupportsCustomPorts: false})

	// Cluster B: only proxies without custom ports.
	registerFakeProxyWithCaps(s, "proxy-b1", "cluster-b.example.com", &proto.ProxyCapabilities{SupportsCustomPorts: false})

	// Cluster C: nil capabilities (legacy proxy).
	registerFakeProxy(s, "proxy-c1", "cluster-c.example.com")

	clusters := s.GetAvailableClusters()
	clusterMap := make(map[string]ClusterInfo)
	for _, c := range clusters {
		clusterMap[c.Address] = c
	}

	require.Len(t, clusters, 3)

	// Cluster A: at least one proxy supports custom ports → true.
	assert.True(t, clusterMap["cluster-a.example.com"].SupportsCustomPorts, "cluster A has a proxy that supports custom ports")
	assert.Equal(t, 2, clusterMap["cluster-a.example.com"].ConnectedProxies)

	// Cluster B: no proxy supports custom ports → false.
	assert.False(t, clusterMap["cluster-b.example.com"].SupportsCustomPorts, "cluster B has no proxy supporting custom ports")

	// Cluster C: nil capabilities → false (conservative default).
	assert.False(t, clusterMap["cluster-c.example.com"].SupportsCustomPorts, "cluster C has legacy proxy with nil capabilities")
}

func TestSendPortMappingUpdateToCluster_AllProxiesReceive(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"

	chCustom := registerFakeProxyWithCaps(s, "proxy-custom", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})
	chLegacy := registerFakeProxyWithCaps(s, "proxy-legacy", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: false})
	chNil := registerFakeProxy(s, "proxy-nil", cluster)

	update := &proto.PortMappingUpdate{
		Type:          proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
		Id:            "pm-1",
		AccountId:     "account-1",
		Protocol:      "tcp",
		ListenPort:    8443,
		TargetAddress: "10.0.0.5:5432",
	}

	s.SendPortMappingUpdateToCluster(update, cluster)

	pmCustom := drainPortMapping(chCustom)
	assert.NotNil(t, pmCustom, "proxy with custom ports should receive port mapping")
	assert.NotEmpty(t, pmCustom.AuthToken, "create should include auth token")

	pmLegacy := drainPortMapping(chLegacy)
	assert.NotNil(t, pmLegacy, "proxy without custom ports should receive port mapping (auto-assigned)")
	assert.NotEmpty(t, pmLegacy.AuthToken, "create should include auth token")

	pmNil := drainPortMapping(chNil)
	assert.NotNil(t, pmNil, "proxy with nil capabilities should receive port mapping")
}

func TestSendPortMappingUpdateToCluster_DeleteNoToken(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"
	ch := registerFakeProxyWithCaps(s, "proxy-a", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})

	update := &proto.PortMappingUpdate{
		Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED,
		Id:        "pm-1",
		AccountId: "account-1",
	}

	s.SendPortMappingUpdateToCluster(update, cluster)

	pm := drainPortMapping(ch)
	require.NotNil(t, pm)
	assert.Empty(t, pm.AuthToken, "delete should not include auth token")
}

func TestSendPortMappingUpdateToCluster_BroadcastWhenEmpty(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	chA := registerFakeProxyWithCaps(s, "proxy-a", "cluster-a", &proto.ProxyCapabilities{SupportsCustomPorts: true})
	chB := registerFakeProxyWithCaps(s, "proxy-b", "cluster-b", &proto.ProxyCapabilities{SupportsCustomPorts: true})

	update := &proto.PortMappingUpdate{
		Type:          proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED,
		Id:            "pm-1",
		AccountId:     "account-1",
		Protocol:      "udp",
		ListenPort:    5060,
		TargetAddress: "10.0.0.5:5060",
	}

	// Empty cluster broadcasts to all.
	s.SendPortMappingUpdateToCluster(update, "")

	pmA := drainPortMapping(chA)
	pmB := drainPortMapping(chB)
	assert.NotNil(t, pmA, "proxy-a should receive broadcast")
	assert.NotNil(t, pmB, "proxy-b should receive broadcast")
	assert.NotEqual(t, pmA.AuthToken, pmB.AuthToken, "tokens must be unique per proxy")
}

func TestSendPortMappingUpdateToCluster_UniqueTokensPerProxy(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	s := &ProxyServiceServer{
		tokenStore: tokenStore,
	}

	const cluster = "proxy.example.com"
	ch1 := registerFakeProxyWithCaps(s, "proxy-1", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})
	ch2 := registerFakeProxyWithCaps(s, "proxy-2", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})
	ch3 := registerFakeProxyWithCaps(s, "proxy-3", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})

	update := &proto.PortMappingUpdate{
		Type:          proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED,
		Id:            "pm-1",
		AccountId:     "account-1",
		Protocol:      "tcp",
		ListenPort:    9090,
		TargetAddress: "10.0.0.5:9090",
	}

	s.SendPortMappingUpdateToCluster(update, cluster)

	tokens := make(map[string]struct{})
	for _, ch := range []chan *proto.GetMappingUpdateResponse{ch1, ch2, ch3} {
		pm := drainPortMapping(ch)
		require.NotNil(t, pm)
		assert.NotEmpty(t, pm.AuthToken)
		_, dup := tokens[pm.AuthToken]
		assert.False(t, dup, "each proxy must get a unique token")
		tokens[pm.AuthToken] = struct{}{}
	}
}

// TestServiceModifyNotifications exercises every possible modification
// scenario for an existing service, verifying the correct update types
// reach the correct clusters.
func TestServiceModifyNotifications(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	newServer := func() (*ProxyServiceServer, map[string]chan *proto.GetMappingUpdateResponse) {
		s := &ProxyServiceServer{
			tokenStore: tokenStore,
		}
		chs := map[string]chan *proto.GetMappingUpdateResponse{
			"cluster-a": registerFakeProxyWithCaps(s, "proxy-a", "cluster-a", &proto.ProxyCapabilities{SupportsCustomPorts: true}),
			"cluster-b": registerFakeProxyWithCaps(s, "proxy-b", "cluster-b", &proto.ProxyCapabilities{SupportsCustomPorts: true}),
		}
		return s, chs
	}

	httpMapping := func(updateType proto.ProxyMappingUpdateType) *proto.GetMappingUpdateResponse {
		return &proto.GetMappingUpdateResponse{
			Mapping: []*proto.ProxyMapping{{
				Type:      updateType,
				Id:        "svc-1",
				AccountId: "acct-1",
				Domain:    "app.example.com",
				Path:      []*proto.PathMapping{{Path: "/", Target: "http://10.0.0.1:8080"}},
			}},
		}
	}

	tlsOnlyMapping := func(updateType proto.ProxyMappingUpdateType) *proto.GetMappingUpdateResponse {
		return &proto.GetMappingUpdateResponse{
			Mapping: []*proto.ProxyMapping{{
				Type:      updateType,
				Id:        "svc-1",
				AccountId: "acct-1",
				Domain:    "app.example.com",
				Tls:       &proto.TLSEndpoint{TargetAddress: "10.0.0.1:443", ListenPort: 8443},
			}},
		}
	}

	t.Run("targets changed sends MODIFIED to same cluster", func(t *testing.T) {
		s, chs := newServer()
		// Manager sends Update for target changes (paths, ports, etc.)
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED), "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg, "cluster-a should receive update")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, msg.Type)
		assert.NotEmpty(t, msg.AuthToken, "MODIFIED should include token")
		assert.True(t, drainEmpty(chs["cluster-b"]), "cluster-b should not receive update")
	})

	t.Run("auth config changed sends MODIFIED", func(t *testing.T) {
		s, chs := newServer()
		update := httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		update.Mapping[0].Auth = &proto.Authentication{Password: true, Pin: true}
		s.SendServiceUpdateToCluster(update, "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, msg.Type)
		assert.True(t, msg.Auth.Password)
		assert.True(t, msg.Auth.Pin)
	})

	t.Run("HTTP to TLS transition sends MODIFIED with TLS config", func(t *testing.T) {
		s, chs := newServer()
		s.SendServiceUpdateToCluster(tlsOnlyMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED), "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, msg.Type)
		assert.NotNil(t, msg.Tls, "TLS config should be present")
		assert.Equal(t, "10.0.0.1:443", msg.Tls.TargetAddress)
		assert.Equal(t, int32(8443), msg.Tls.ListenPort)
		assert.Empty(t, msg.Path, "HTTP paths should be empty after transition")
	})

	t.Run("TLS to HTTP transition sends MODIFIED without TLS", func(t *testing.T) {
		s, chs := newServer()
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED), "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, msg.Type)
		assert.Nil(t, msg.Tls, "TLS should be absent after transition")
		assert.True(t, len(msg.Path) > 0)
	})

	t.Run("TLS port changed sends MODIFIED with new port", func(t *testing.T) {
		s, chs := newServer()
		update := tlsOnlyMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		update.Mapping[0].Tls.ListenPort = 9443
		s.SendServiceUpdateToCluster(update, "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, int32(9443), msg.Tls.ListenPort)
	})

	t.Run("disable sends REMOVED to cluster", func(t *testing.T) {
		s, chs := newServer()
		// Manager sends Delete when service is disabled
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED), "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, msg.Type)
		assert.Empty(t, msg.AuthToken, "DELETE should not have token")
	})

	t.Run("enable sends CREATED to cluster", func(t *testing.T) {
		s, chs := newServer()
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED), "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, msg.Type)
		assert.NotEmpty(t, msg.AuthToken)
	})

	t.Run("domain change with cluster change sends DELETE to old CREATE to new", func(t *testing.T) {
		s, chs := newServer()
		// This is the pattern the manager produces:
		// 1. DELETE on old cluster
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED), "cluster-a")
		// 2. CREATE on new cluster
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED), "cluster-b")

		msgA := drainMapping(chs["cluster-a"])
		require.NotNil(t, msgA, "old cluster should receive DELETE")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, msgA.Type)

		msgB := drainMapping(chs["cluster-b"])
		require.NotNil(t, msgB, "new cluster should receive CREATE")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, msgB.Type)
		assert.NotEmpty(t, msgB.AuthToken)
	})

	t.Run("domain change same cluster sends DELETE then CREATE", func(t *testing.T) {
		s, chs := newServer()
		// Domain changes within same cluster: manager sends DELETE (old domain) + CREATE (new domain).
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED), "cluster-a")
		s.SendServiceUpdateToCluster(httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED), "cluster-a")

		msgDel := drainMapping(chs["cluster-a"])
		require.NotNil(t, msgDel, "same cluster should receive DELETE")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, msgDel.Type)

		msgCreate := drainMapping(chs["cluster-a"])
		require.NotNil(t, msgCreate, "same cluster should receive CREATE")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, msgCreate.Type)
		assert.NotEmpty(t, msgCreate.AuthToken)
	})

	t.Run("TLS custom port filtered for legacy proxy", func(t *testing.T) {
		s := &ProxyServiceServer{
			tokenStore: tokenStore,
		}
		const cluster = "proxy.example.com"
		chModern := registerFakeProxyWithCaps(s, "modern", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: true})
		chLegacy := registerFakeProxyWithCaps(s, "legacy", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: false})

		// TLS with custom port
		s.SendServiceUpdateToCluster(tlsOnlyMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED), cluster)

		msgModern := drainMapping(chModern)
		require.NotNil(t, msgModern, "modern proxy receives TLS update")
		assert.NotNil(t, msgModern.Tls)

		msgLegacy := drainMapping(chLegacy)
		assert.Nil(t, msgLegacy, "legacy proxy should NOT receive mapping with custom TLS port")
	})

	t.Run("TLS on default port NOT filtered for legacy proxy", func(t *testing.T) {
		s := &ProxyServiceServer{
			tokenStore: tokenStore,
		}
		const cluster = "proxy.example.com"
		chLegacy := registerFakeProxyWithCaps(s, "legacy", cluster, &proto.ProxyCapabilities{SupportsCustomPorts: false})

		update := tlsOnlyMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		update.Mapping[0].Tls.ListenPort = 0 // default port
		s.SendServiceUpdateToCluster(update, cluster)

		msgLegacy := drainMapping(chLegacy)
		assert.NotNil(t, msgLegacy, "legacy proxy should receive TLS on default port")
	})

	t.Run("passthrough and rewrite flags propagated", func(t *testing.T) {
		s, chs := newServer()
		update := httpMapping(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		update.Mapping[0].PassHostHeader = true
		update.Mapping[0].RewriteRedirects = true
		s.SendServiceUpdateToCluster(update, "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.True(t, msg.PassHostHeader)
		assert.True(t, msg.RewriteRedirects)
	})

	t.Run("multiple paths propagated in MODIFIED", func(t *testing.T) {
		s, chs := newServer()
		update := &proto.GetMappingUpdateResponse{
			Mapping: []*proto.ProxyMapping{{
				Type:      proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED,
				Id:        "svc-multi",
				AccountId: "acct-1",
				Domain:    "multi.example.com",
				Path: []*proto.PathMapping{
					{Path: "/", Target: "http://10.0.0.1:8080"},
					{Path: "/api", Target: "http://10.0.0.2:9090"},
					{Path: "/ws", Target: "http://10.0.0.3:3000"},
				},
			}},
		}
		s.SendServiceUpdateToCluster(update, "cluster-a")

		msg := drainMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		require.Len(t, msg.Path, 3, "all paths should be present")
		assert.Equal(t, "/", msg.Path[0].Path)
		assert.Equal(t, "/api", msg.Path[1].Path)
		assert.Equal(t, "/ws", msg.Path[2].Path)
	})
}

// TestPortMappingModifyNotifications exercises port mapping modification
// scenarios, including cluster changes.
func TestPortMappingModifyNotifications(t *testing.T) {
	tokenStore := NewOneTimeTokenStore(time.Hour)
	defer tokenStore.Close()

	newServer := func() (*ProxyServiceServer, map[string]chan *proto.GetMappingUpdateResponse) {
		s := &ProxyServiceServer{
			tokenStore: tokenStore,
		}
		chs := map[string]chan *proto.GetMappingUpdateResponse{
			"cluster-a": registerFakeProxyWithCaps(s, "proxy-a", "cluster-a", &proto.ProxyCapabilities{SupportsCustomPorts: true}),
			"cluster-b": registerFakeProxyWithCaps(s, "proxy-b", "cluster-b", &proto.ProxyCapabilities{SupportsCustomPorts: true}),
		}
		return s, chs
	}

	basePM := func(updateType proto.ProxyMappingUpdateType) *proto.PortMappingUpdate {
		return &proto.PortMappingUpdate{
			Type:          updateType,
			Id:            "pm-1",
			AccountId:     "acct-1",
			Name:          "database",
			Protocol:      "tcp",
			ListenPort:    5432,
			TargetAddress: "10.0.0.5:5432",
		}
	}

	t.Run("target change sends MODIFIED to same cluster", func(t *testing.T) {
		s, chs := newServer()
		pm := basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		pm.TargetAddress = "10.0.0.99:5432"
		s.SendPortMappingUpdateToCluster(pm, "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, msg.Type)
		assert.Equal(t, "10.0.0.99:5432", msg.TargetAddress)
		assert.NotEmpty(t, msg.AuthToken)
		assert.True(t, drainEmpty(chs["cluster-b"]))
	})

	t.Run("port change sends MODIFIED", func(t *testing.T) {
		s, chs := newServer()
		pm := basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		pm.ListenPort = 15432
		s.SendPortMappingUpdateToCluster(pm, "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, int32(15432), msg.ListenPort)
	})

	t.Run("protocol change sends MODIFIED", func(t *testing.T) {
		s, chs := newServer()
		pm := basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		pm.Protocol = "udp"
		s.SendPortMappingUpdateToCluster(pm, "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, "udp", msg.Protocol)
	})

	t.Run("disable sends REMOVED", func(t *testing.T) {
		s, chs := newServer()
		s.SendPortMappingUpdateToCluster(basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED), "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, msg.Type)
		assert.Empty(t, msg.AuthToken)
	})

	t.Run("enable sends CREATED", func(t *testing.T) {
		s, chs := newServer()
		s.SendPortMappingUpdateToCluster(basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED), "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, msg.Type)
		assert.NotEmpty(t, msg.AuthToken)
	})

	t.Run("cluster change sends REMOVED to old and CREATED to new", func(t *testing.T) {
		s, chs := newServer()
		// Simulates what the manager does on cluster change:
		s.SendPortMappingUpdateToCluster(basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED), "cluster-a")
		s.SendPortMappingUpdateToCluster(basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED), "cluster-b")

		msgA := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msgA, "old cluster should get REMOVED")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, msgA.Type)

		msgB := drainPortMapping(chs["cluster-b"])
		require.NotNil(t, msgB, "new cluster should get CREATED")
		assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, msgB.Type)
		assert.NotEmpty(t, msgB.AuthToken)
	})

	t.Run("proxy_protocol flag propagated", func(t *testing.T) {
		s, chs := newServer()
		pm := basePM(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED)
		pm.ProxyProtocol = true
		s.SendPortMappingUpdateToCluster(pm, "cluster-a")

		msg := drainPortMapping(chs["cluster-a"])
		require.NotNil(t, msg)
		assert.True(t, msg.ProxyProtocol)
	})
}
