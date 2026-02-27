package portmapping

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func intPtr(v int) *int { return &v }

func validPortMapping() *PortMapping {
	return &PortMapping{
		ID:           "test-id",
		AccountID:    "acct-1",
		Name:         "web-forward",
		ProxyCluster: "cluster-1.example.com",
		Protocol:     ProtocolTCP,
		ListenPort:   8080,
		TargetID:     "peer-abc",
		TargetType:   reverseproxy.TargetTypePeer,
		TargetPort:   80,
		Enabled:      true,
	}
}

func TestValidate_Valid(t *testing.T) {
	pm := validPortMapping()
	assert.NoError(t, pm.Validate())
}

func TestValidate_ValidUDP(t *testing.T) {
	pm := validPortMapping()
	pm.Protocol = ProtocolUDP
	assert.NoError(t, pm.Validate())
}

func TestValidate_ValidHostTarget(t *testing.T) {
	pm := validPortMapping()
	pm.TargetType = reverseproxy.TargetTypeHost
	assert.NoError(t, pm.Validate())
}

func TestValidate_ValidSubnetTarget(t *testing.T) {
	pm := validPortMapping()
	pm.TargetType = reverseproxy.TargetTypeSubnet
	pm.TargetHost = netip.MustParseAddr("10.0.0.5")
	assert.NoError(t, pm.Validate())
}

func TestValidate_NameRequired(t *testing.T) {
	pm := validPortMapping()
	pm.Name = ""
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "name is required")
}

func TestValidate_NameMaxLength(t *testing.T) {
	pm := validPortMapping()
	pm.Name = strings.Repeat("a", 256)
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "name exceeds maximum length")
}

func TestValidate_NameExactMaxLength(t *testing.T) {
	pm := validPortMapping()
	pm.Name = strings.Repeat("a", 255)
	assert.NoError(t, pm.Validate())
}

func TestValidate_InvalidProtocol(t *testing.T) {
	pm := validPortMapping()
	pm.Protocol = "sctp"
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "protocol must be tcp or udp")
}

func TestValidate_EmptyProtocol(t *testing.T) {
	pm := validPortMapping()
	pm.Protocol = ""
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "protocol must be tcp or udp")
}

func TestValidate_ListenPortZero(t *testing.T) {
	pm := validPortMapping()
	pm.ListenPort = 0
	err := pm.Validate()
	require.NoError(t, err, "ListenPort 0 is valid (means auto-assign)")
}

func TestValidate_TargetIDRequired(t *testing.T) {
	pm := validPortMapping()
	pm.TargetID = ""
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_id is required")
}

func TestValidate_InvalidTargetType(t *testing.T) {
	pm := validPortMapping()
	pm.TargetType = "invalid"
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_type must be")
}

func TestValidate_SubnetMissingTargetHost(t *testing.T) {
	pm := validPortMapping()
	pm.TargetType = reverseproxy.TargetTypeSubnet
	// TargetHost is zero value (invalid)
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_host is required for subnet targets")
}

func TestValidate_TargetPortZero(t *testing.T) {
	pm := validPortMapping()
	pm.TargetPort = 0
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "target_port must be between 1 and 65535")
}

func TestValidate_ProxyClusterRequired(t *testing.T) {
	pm := validPortMapping()
	pm.ProxyCluster = ""
	err := pm.Validate()
	require.Error(t, err)
	assert.Contains(t, err.Error(), "proxy_cluster is required")
}

func TestFromAPIRequest_BasicMapping(t *testing.T) {
	proxyProto := true
	cluster := "cluster-1.example.com"
	req := &api.PortMappingRequest{
		Name:          "web-forward",
		Protocol:      "tcp",
		ListenPort:    intPtr(443),
		TargetId:      "peer-abc",
		TargetType:    api.PortMappingTargetTypePeer,
		TargetPort:    80,
		Enabled:       true,
		ProxyProtocol: &proxyProto,
		ProxyCluster:  &cluster,
	}

	var pm PortMapping
	err := pm.FromAPIRequest(req, "acct-1")
	require.NoError(t, err)

	assert.Equal(t, "acct-1", pm.AccountID)
	assert.Equal(t, "web-forward", pm.Name)
	assert.Equal(t, ProtocolTCP, pm.Protocol)
	assert.Equal(t, uint16(443), pm.ListenPort)
	assert.Equal(t, "peer-abc", pm.TargetID)
	assert.Equal(t, reverseproxy.TargetTypePeer, pm.TargetType)
	assert.Equal(t, uint16(80), pm.TargetPort)
	assert.True(t, pm.Enabled)
	assert.True(t, pm.ProxyProtocol)
	assert.Equal(t, "cluster-1.example.com", pm.ProxyCluster)
}

func TestFromAPIRequest_ValidTargetHost(t *testing.T) {
	host := "10.0.0.5"
	req := &api.PortMappingRequest{
		Name:       "subnet-fwd",
		Protocol:   "tcp",
		ListenPort: intPtr(8080),
		TargetId:   "net-1",
		TargetType: api.PortMappingTargetTypeSubnet,
		TargetPort: 80,
		TargetHost: &host,
		Enabled:    true,
	}

	var pm PortMapping
	err := pm.FromAPIRequest(req, "acct-1")
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("10.0.0.5"), pm.TargetHost)
}

func TestFromAPIRequest_InvalidTargetHost(t *testing.T) {
	host := "not-an-ip"
	req := &api.PortMappingRequest{
		Name:       "bad-host",
		Protocol:   "tcp",
		ListenPort: intPtr(8080),
		TargetId:   "net-1",
		TargetType: api.PortMappingTargetTypeSubnet,
		TargetPort: 80,
		TargetHost: &host,
		Enabled:    true,
	}

	var pm PortMapping
	err := pm.FromAPIRequest(req, "acct-1")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "parse target_host")
}

func TestFromAPIRequest_NilOptionalFields(t *testing.T) {
	req := &api.PortMappingRequest{
		Name:       "minimal",
		Protocol:   "udp",
		ListenPort: intPtr(5000),
		TargetId:   "peer-1",
		TargetType: api.PortMappingTargetTypePeer,
		TargetPort: 5000,
		Enabled:    false,
	}

	var pm PortMapping
	err := pm.FromAPIRequest(req, "acct-2")
	require.NoError(t, err)

	assert.False(t, pm.ProxyProtocol, "ProxyProtocol should default to false")
	assert.Empty(t, pm.ProxyCluster, "ProxyCluster should be empty when nil")
	assert.False(t, pm.TargetHost.IsValid(), "TargetHost should be zero value when nil")
}

func TestToProto_BasicMapping(t *testing.T) {
	pm := &PortMapping{
		ID:              "pm-1",
		AccountID:       "acct-1",
		Name:            "test",
		Protocol:        ProtocolTCP,
		ListenPort:      443,
		TargetID:        "peer-abc",
		TargetType:      reverseproxy.TargetTypePeer,
		TargetPort:      80,
		ResolvedAddress: "100.64.0.1:80",
		ProxyProtocol:   true,
	}

	result := pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, "tok-123")

	assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, result.Type)
	assert.Equal(t, "pm-1", result.Id)
	assert.Equal(t, "acct-1", result.AccountId)
	assert.Equal(t, "test", result.Name)
	assert.Equal(t, "tcp", result.Protocol)
	assert.Equal(t, int32(443), result.ListenPort)
	assert.Equal(t, "100.64.0.1:80", result.TargetAddress)
	assert.True(t, result.ProxyProtocol)
	assert.Equal(t, "tok-123", result.AuthToken)
	assert.Equal(t, "peer-abc", result.TargetId)
	assert.Equal(t, "peer", result.TargetType)
	assert.Equal(t, int32(80), result.TargetPort)
}

func TestToProto_UpdateTypes(t *testing.T) {
	pm := validPortMapping()

	modified := pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, "")
	assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, modified.Type)

	removed := pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, "")
	assert.Equal(t, proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, removed.Type)
}

func TestCopy_DeepCopy(t *testing.T) {
	original := &PortMapping{
		ID:              "pm-1",
		AccountID:       "acct-1",
		Name:            "original",
		ProxyCluster:    "cluster-1",
		Protocol:        ProtocolTCP,
		ListenPort:      8080,
		TargetID:        "peer-1",
		TargetType:      reverseproxy.TargetTypePeer,
		TargetPort:      80,
		TargetHost:      netip.MustParseAddr("10.0.0.1"),
		ResolvedAddress: "100.64.0.1:80",
		ProxyProtocol:   true,
		Enabled:         true,
		Meta: PortMappingMeta{
			CreatedAt: time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
			Status:    StatusActive,
		},
	}

	copied := original.Copy()

	assert.Equal(t, original.ID, copied.ID)
	assert.Equal(t, original.AccountID, copied.AccountID)
	assert.Equal(t, original.Name, copied.Name)
	assert.Equal(t, original.ProxyCluster, copied.ProxyCluster)
	assert.Equal(t, original.Protocol, copied.Protocol)
	assert.Equal(t, original.ListenPort, copied.ListenPort)
	assert.Equal(t, original.TargetID, copied.TargetID)
	assert.Equal(t, original.TargetType, copied.TargetType)
	assert.Equal(t, original.TargetPort, copied.TargetPort)
	assert.Equal(t, original.TargetHost, copied.TargetHost)
	assert.Equal(t, original.ResolvedAddress, copied.ResolvedAddress)
	assert.Equal(t, original.ProxyProtocol, copied.ProxyProtocol)
	assert.Equal(t, original.Enabled, copied.Enabled)
	assert.Equal(t, original.Meta, copied.Meta)

	// Mutating the copy should not affect the original.
	copied.Name = "modified"
	copied.ListenPort = 9090
	copied.Meta.Status = StatusError

	assert.Equal(t, "original", original.Name, "original name should be unchanged")
	assert.Equal(t, uint16(8080), original.ListenPort, "original listen port should be unchanged")
	assert.Equal(t, StatusActive, original.Meta.Status, "original status should be unchanged")
}

func TestToAPIResponse_BasicConversion(t *testing.T) {
	pm := &PortMapping{
		ID:            "pm-1",
		Name:          "api-test",
		ProxyCluster:  "cluster-1",
		Protocol:      ProtocolTCP,
		ListenPort:    443,
		TargetID:      "peer-abc",
		TargetType:    reverseproxy.TargetTypePeer,
		TargetPort:    80,
		ProxyProtocol: true,
		Enabled:       true,
		Meta: PortMappingMeta{
			CreatedAt: time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC),
			Status:    StatusActive,
		},
	}

	resp := pm.ToAPIResponse()

	assert.Equal(t, "pm-1", resp.Id)
	assert.Equal(t, "api-test", resp.Name)
	assert.Equal(t, api.PortMappingProtocol("tcp"), resp.Protocol)
	assert.Equal(t, 443, resp.ListenPort)
	assert.Equal(t, "peer-abc", resp.TargetId)
	assert.Equal(t, api.PortMappingTargetType("peer"), resp.TargetType)
	assert.Equal(t, 80, resp.TargetPort)
	require.NotNil(t, resp.ProxyProtocol)
	assert.True(t, *resp.ProxyProtocol)
	assert.True(t, resp.Enabled)
	assert.Equal(t, time.Date(2025, 6, 15, 12, 0, 0, 0, time.UTC), resp.Meta.CreatedAt)
	assert.Equal(t, api.PortMappingMetaStatus("active"), resp.Meta.Status)
	require.NotNil(t, resp.ProxyCluster, "ProxyCluster should be set")
	assert.Equal(t, "cluster-1", *resp.ProxyCluster)
}

func TestToAPIResponse_WithTargetHost(t *testing.T) {
	pm := validPortMapping()
	pm.TargetHost = netip.MustParseAddr("192.168.1.100")

	resp := pm.ToAPIResponse()

	require.NotNil(t, resp.TargetHost)
	assert.Equal(t, "192.168.1.100", *resp.TargetHost)
}

func TestToAPIResponse_NoTargetHost(t *testing.T) {
	pm := validPortMapping()
	// TargetHost is zero value

	resp := pm.ToAPIResponse()

	assert.Nil(t, resp.TargetHost, "TargetHost should be nil when not set")
}

func TestToAPIResponse_EmptyProxyCluster(t *testing.T) {
	pm := validPortMapping()
	pm.ProxyCluster = ""

	resp := pm.ToAPIResponse()

	assert.Nil(t, resp.ProxyCluster, "ProxyCluster should be nil when empty")
}
