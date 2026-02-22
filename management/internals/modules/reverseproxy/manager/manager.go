package manager

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"strconv"
	"time"

	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	log "github.com/sirupsen/logrus"

	"slices"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/portmapping"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/sessionkey"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/settings"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

const unknownHostPlaceholder = "unknown"

// ClusterDeriver derives the proxy cluster from a domain.
type ClusterDeriver interface {
	DeriveClusterFromDomain(ctx context.Context, accountID, domain string) (string, error)
	GetClusterDomains() []string
}

type managerImpl struct {
	store              store.Store
	accountManager     account.Manager
	permissionsManager permissions.Manager
	settingsManager    settings.Manager
	proxyGRPCServer    *nbgrpc.ProxyServiceServer
	clusterDeriver     ClusterDeriver
	exposeTracker      *exposeTracker
}

// NewManager creates a new service manager.
func NewManager(store store.Store, accountManager account.Manager, permissionsManager permissions.Manager, settingsManager settings.Manager, proxyGRPCServer *nbgrpc.ProxyServiceServer, clusterDeriver ClusterDeriver) reverseproxy.Manager {
	mgr := &managerImpl{
		store:              store,
		accountManager:     accountManager,
		permissionsManager: permissionsManager,
		settingsManager:    settingsManager,
		proxyGRPCServer:    proxyGRPCServer,
		clusterDeriver:     clusterDeriver,
	}
	mgr.exposeTracker = &exposeTracker{manager: mgr}
	return mgr
}

// StartExposeReaper delegates to the expose tracker.
func (m *managerImpl) StartExposeReaper(ctx context.Context) {
	m.exposeTracker.StartExposeReaper(ctx)
}

func (m *managerImpl) GetAllServices(ctx context.Context, accountID, userID string) ([]*reverseproxy.Service, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	services, err := m.store.GetAccountServices(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to get services: %w", err)
	}

	for _, service := range services {
		err = m.replaceHostByLookup(ctx, accountID, service)
		if err != nil {
			return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
		}
	}

	return services, nil
}

func (m *managerImpl) replaceHostByLookup(ctx context.Context, accountID string, service *reverseproxy.Service) error {
	for _, target := range service.Targets {
		switch target.TargetType {
		case reverseproxy.TargetTypePeer:
			peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, target.TargetId)
			if err != nil {
				log.WithContext(ctx).Warnf("failed to get peer by id %s for service %s: %v", target.TargetId, service.ID, err)
				target.Host = unknownHostPlaceholder
				continue
			}
			target.Host = peer.IP.String()
		case reverseproxy.TargetTypeHost:
			resource, err := m.store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, accountID, target.TargetId)
			if err != nil {
				log.WithContext(ctx).Warnf("failed to get resource by id %s for service %s: %v", target.TargetId, service.ID, err)
				target.Host = unknownHostPlaceholder
				continue
			}
			target.Host = resource.Prefix.Addr().String()
		case reverseproxy.TargetTypeDomain:
			resource, err := m.store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, accountID, target.TargetId)
			if err != nil {
				log.WithContext(ctx).Warnf("failed to get resource by id %s for service %s: %v", target.TargetId, service.ID, err)
				target.Host = unknownHostPlaceholder
				continue
			}
			target.Host = resource.Domain
		case reverseproxy.TargetTypeSubnet:
			// For subnets we do not do any lookups on the resource
		default:
			return fmt.Errorf("unknown target type: %s", target.TargetType)
		}
	}

	if err := m.resolveTLSTarget(ctx, accountID, service); err != nil {
		return fmt.Errorf("resolve TLS target for service %s: %w", service.ID, err)
	}

	return nil
}

func (m *managerImpl) resolveTLSTarget(ctx context.Context, accountID string, service *reverseproxy.Service) error {
	if service.TLSTargetID == "" {
		return nil
	}

	port := strconv.FormatUint(uint64(service.TLSTargetPort), 10)

	switch service.TLSTargetType {
	case reverseproxy.TargetTypePeer:
		peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, service.TLSTargetID)
		if err != nil {
			return fmt.Errorf("resolve peer %s: %w", service.TLSTargetID, err)
		}
		service.TLSResolvedAddress = net.JoinHostPort(peer.IP.String(), port)
	case reverseproxy.TargetTypeHost:
		resource, err := m.store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, accountID, service.TLSTargetID)
		if err != nil {
			return fmt.Errorf("resolve resource %s: %w", service.TLSTargetID, err)
		}
		service.TLSResolvedAddress = net.JoinHostPort(resource.Prefix.Addr().String(), port)
	case reverseproxy.TargetTypeSubnet:
		service.TLSResolvedAddress = net.JoinHostPort(service.TLSTargetHost.String(), port)
	default:
		return fmt.Errorf("unsupported TLS target type %q", service.TLSTargetType)
	}
	return nil
}

func (m *managerImpl) GetService(ctx context.Context, accountID, userID, serviceID string) (*reverseproxy.Service, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	service, err := m.store.GetServiceByID(ctx, store.LockingStrengthNone, accountID, serviceID)
	if err != nil {
		return nil, fmt.Errorf("failed to get service: %w", err)
	}

	err = m.replaceHostByLookup(ctx, accountID, service)
	if err != nil {
		return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
	}
	return service, nil
}

func (m *managerImpl) CreateService(ctx context.Context, accountID, userID string, service *reverseproxy.Service) (*reverseproxy.Service, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Create)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	if err := m.initializeServiceForCreate(ctx, accountID, service); err != nil {
		return nil, err
	}

	if err := m.persistNewService(ctx, accountID, service); err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, service.ID, accountID, activity.ServiceCreated, service.EventMeta())

	err = m.replaceHostByLookup(ctx, accountID, service)
	if err != nil {
		return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
	}

	m.sendServiceUpdate(service, reverseproxy.Create, service.ProxyCluster, "")

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return service, nil
}

func (m *managerImpl) initializeServiceForCreate(ctx context.Context, accountID string, service *reverseproxy.Service) error {
	if service.ProxyCluster == "" && m.clusterDeriver != nil {
		proxyCluster, err := m.clusterDeriver.DeriveClusterFromDomain(ctx, accountID, service.Domain)
		if err != nil {
			log.WithError(err).Warnf("could not derive cluster from domain %s, updates will broadcast to all proxy servers", service.Domain)
			return status.Errorf(status.PreconditionFailed, "could not derive cluster from domain %s: %v", service.Domain, err)
		}
		service.ProxyCluster = proxyCluster
	}

	service.AccountID = accountID
	service.InitNewRecord()

	if err := service.Auth.HashSecrets(); err != nil {
		return fmt.Errorf("hash secrets: %w", err)
	}

	keyPair, err := sessionkey.GenerateKeyPair()
	if err != nil {
		return fmt.Errorf("generate session keys: %w", err)
	}
	service.SessionPrivateKey = keyPair.PrivateKey
	service.SessionPublicKey = keyPair.PublicKey

	return nil
}

func (m *managerImpl) persistNewService(ctx context.Context, accountID string, service *reverseproxy.Service) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		if err := m.checkDomainAvailable(ctx, transaction, accountID, service.Domain, ""); err != nil {
			return err
		}

		if err := m.checkPortConflict(ctx, transaction, service); err != nil {
			return err
		}

		if err := validateTargetReferences(ctx, transaction, accountID, service.Targets); err != nil {
			return err
		}

		if err := validateTLSTargetReference(ctx, transaction, accountID, service); err != nil {
			return err
		}

		if err := transaction.CreateService(ctx, service); err != nil {
			return fmt.Errorf("create service: %w", err)
		}

		return nil
	})
}

func (m *managerImpl) checkDomainAvailable(ctx context.Context, transaction store.Store, accountID, domain, excludeServiceID string) error {
	existingService, err := transaction.GetServiceByDomain(ctx, accountID, domain)
	if err != nil {
		if sErr, ok := status.FromError(err); !ok || sErr.Type() != status.NotFound {
			return fmt.Errorf("failed to check existing service: %w", err)
		}
		return nil
	}

	if existingService != nil && existingService.ID != excludeServiceID {
		return status.Errorf(status.AlreadyExists, "service with domain %s already exists", domain)
	}

	return nil
}

// checkPortConflict rejects two TLS services on the same cluster+port.
// Cross-resource conflicts (service TLS vs port mapping TCP) are intentionally
// not checked: the proxy router multiplexes TLS (via SNI) and raw TCP (via
// fallback) on the same listener.
func (m *managerImpl) checkPortConflict(ctx context.Context, transaction store.Store, service *reverseproxy.Service) error {
	if service.TLSTargetID == "" || service.TLSListenPort == 0 {
		return nil
	}

	existing, err := transaction.GetServicesByClusterAndPort(ctx, store.LockingStrengthUpdate, service.ProxyCluster, "tls", service.TLSListenPort)
	if err != nil {
		return fmt.Errorf("query TLS port conflicts: %w", err)
	}
	for _, s := range existing {
		if s.ID == service.ID {
			continue
		}
		return status.Errorf(status.AlreadyExists,
			"TLS port %d is already in use by service %q on cluster %s",
			service.TLSListenPort, s.Name, service.ProxyCluster)
	}

	return nil
}

func (m *managerImpl) UpdateService(ctx context.Context, accountID, userID string, service *reverseproxy.Service) (*reverseproxy.Service, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Update)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	if err := service.Auth.HashSecrets(); err != nil {
		return nil, fmt.Errorf("hash secrets: %w", err)
	}

	updateInfo, err := m.persistServiceUpdate(ctx, accountID, service)
	if err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, service.ID, accountID, activity.ServiceUpdated, service.EventMeta())

	if err := m.replaceHostByLookup(ctx, accountID, service); err != nil {
		return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
	}

	m.sendServiceUpdateNotifications(service, updateInfo)
	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return service, nil
}

type serviceUpdateInfo struct {
	oldCluster            string
	oldDomain             string
	domainChanged         bool
	serviceEnabledChanged bool
}

func (m *managerImpl) persistServiceUpdate(ctx context.Context, accountID string, service *reverseproxy.Service) (*serviceUpdateInfo, error) {
	var updateInfo serviceUpdateInfo

	err := m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		existingService, err := transaction.GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, service.ID)
		if err != nil {
			return err
		}

		updateInfo.oldCluster = existingService.ProxyCluster
		updateInfo.oldDomain = existingService.Domain
		updateInfo.domainChanged = existingService.Domain != service.Domain

		if updateInfo.domainChanged {
			if err := m.handleDomainChange(ctx, transaction, accountID, service); err != nil {
				return err
			}
		} else {
			service.ProxyCluster = existingService.ProxyCluster
		}

		endpointsChanged := existingService.TLSTargetID != service.TLSTargetID ||
			existingService.TLSTargetType != service.TLSTargetType ||
			existingService.TLSTargetPort != service.TLSTargetPort ||
			existingService.TLSListenPort != service.TLSListenPort
		if endpointsChanged {
			if err := m.checkPortConflict(ctx, transaction, service); err != nil {
				return err
			}
		}

		m.preserveExistingAuthSecrets(service, existingService)
		m.preserveServiceMetadata(service, existingService)
		updateInfo.serviceEnabledChanged = existingService.Enabled != service.Enabled

		if err := validateTargetReferences(ctx, transaction, accountID, service.Targets); err != nil {
			return err
		}

		if err := validateTLSTargetReference(ctx, transaction, accountID, service); err != nil {
			return err
		}

		if err := transaction.UpdateService(ctx, service); err != nil {
			return fmt.Errorf("update service: %w", err)
		}

		return nil
	})

	return &updateInfo, err
}

func (m *managerImpl) handleDomainChange(ctx context.Context, transaction store.Store, accountID string, service *reverseproxy.Service) error {
	if err := m.checkDomainAvailable(ctx, transaction, accountID, service.Domain, service.ID); err != nil {
		return err
	}

	if m.clusterDeriver != nil {
		newCluster, err := m.clusterDeriver.DeriveClusterFromDomain(ctx, accountID, service.Domain)
		if err != nil {
			log.WithError(err).Warnf("could not derive cluster from domain %s", service.Domain)
		} else {
			service.ProxyCluster = newCluster
		}
	}

	return nil
}

func (m *managerImpl) preserveExistingAuthSecrets(service, existingService *reverseproxy.Service) {
	if service.Auth.PasswordAuth != nil && service.Auth.PasswordAuth.Enabled &&
		existingService.Auth.PasswordAuth != nil && existingService.Auth.PasswordAuth.Enabled &&
		service.Auth.PasswordAuth.Password == "" {
		service.Auth.PasswordAuth = existingService.Auth.PasswordAuth
	}

	if service.Auth.PinAuth != nil && service.Auth.PinAuth.Enabled &&
		existingService.Auth.PinAuth != nil && existingService.Auth.PinAuth.Enabled &&
		service.Auth.PinAuth.Pin == "" {
		service.Auth.PinAuth = existingService.Auth.PinAuth
	}
}

func (m *managerImpl) preserveServiceMetadata(service, existingService *reverseproxy.Service) {
	service.Meta = existingService.Meta
	service.SessionPrivateKey = existingService.SessionPrivateKey
	service.SessionPublicKey = existingService.SessionPublicKey

	// Only reset status to pending when proxy-relevant configuration changed.
	proxyConfigChanged := existingService.Domain != service.Domain ||
		existingService.TLSTargetID != service.TLSTargetID ||
		existingService.TLSTargetType != service.TLSTargetType ||
		existingService.TLSTargetPort != service.TLSTargetPort ||
		existingService.TLSListenPort != service.TLSListenPort ||
		existingService.Enabled != service.Enabled ||
		targetsChanged(existingService.Targets, service.Targets)
	if proxyConfigChanged {
		service.Meta.Status = string(reverseproxy.StatusPending)
	}
}

// targetsChanged reports whether two target slices differ in a proxy-relevant way.
func targetsChanged(a, b []*reverseproxy.Target) bool {
	if len(a) != len(b) {
		return true
	}
	for i := range a {
		if a[i].TargetId != b[i].TargetId || a[i].TargetType != b[i].TargetType ||
			a[i].Host != b[i].Host || a[i].Port != b[i].Port ||
			a[i].Protocol != b[i].Protocol || a[i].Enabled != b[i].Enabled {
			return true
		}
	}
	return false
}

func (m *managerImpl) sendServiceUpdateNotifications(service *reverseproxy.Service, updateInfo *serviceUpdateInfo) {
	switch {
	case updateInfo.domainChanged && updateInfo.oldCluster != service.ProxyCluster:
		m.sendDomainChangeDelete(service, updateInfo.oldDomain, updateInfo.oldCluster)
		m.sendServiceUpdate(service, reverseproxy.Create, service.ProxyCluster, "")
	case updateInfo.domainChanged:
		// Same cluster but domain changed: the proxy uses the domain to key
		// routes, so a MODIFIED with the new domain cannot clean up the old
		// domain's routes. Send DELETE (old domain) + CREATE (new domain).
		m.sendDomainChangeDelete(service, updateInfo.oldDomain, service.ProxyCluster)
		m.sendServiceUpdate(service, reverseproxy.Create, service.ProxyCluster, "")
	case !service.Enabled && updateInfo.serviceEnabledChanged:
		m.sendServiceUpdate(service, reverseproxy.Delete, service.ProxyCluster, "")
	case service.Enabled && updateInfo.serviceEnabledChanged:
		m.sendServiceUpdate(service, reverseproxy.Create, service.ProxyCluster, "")
	default:
		m.sendServiceUpdate(service, reverseproxy.Update, service.ProxyCluster, "")
	}
}

func (m *managerImpl) sendServiceUpdate(service *reverseproxy.Service, operation reverseproxy.Operation, cluster, oldService string) {
	oidcCfg := m.proxyGRPCServer.GetOIDCValidationConfig()
	mapping := service.ToProtoMapping(operation, oldService, oidcCfg)
	m.sendMappingsToCluster([]*proto.ProxyMapping{mapping}, cluster)
}

// sendDomainChangeDelete sends a DELETE with the old domain so the proxy can
// clean up routes keyed by the previous domain name.
func (m *managerImpl) sendDomainChangeDelete(service *reverseproxy.Service, oldDomain, cluster string) {
	oidcCfg := m.proxyGRPCServer.GetOIDCValidationConfig()
	deleteMapping := service.ToProtoMapping(reverseproxy.Delete, "", oidcCfg)
	deleteMapping.Domain = oldDomain
	m.sendMappingsToCluster([]*proto.ProxyMapping{deleteMapping}, cluster)
}

func (m *managerImpl) sendMappingsToCluster(mappings []*proto.ProxyMapping, cluster string) {
	if len(mappings) == 0 {
		return
	}
	update := &proto.GetMappingUpdateResponse{
		Mapping: mappings,
	}
	m.proxyGRPCServer.SendServiceUpdateToCluster(update, cluster)
}

// validateTargetReferences checks that all target IDs reference existing peers or resources in the account.
func validateTargetReferences(ctx context.Context, transaction store.Store, accountID string, targets []*reverseproxy.Target) error {
	for _, target := range targets {
		switch target.TargetType {
		case reverseproxy.TargetTypePeer:
			if _, err := transaction.GetPeerByID(ctx, store.LockingStrengthShare, accountID, target.TargetId); err != nil {
				if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
					return status.Errorf(status.InvalidArgument, "peer target %q not found in account", target.TargetId)
				}
				return fmt.Errorf("look up peer target %q: %w", target.TargetId, err)
			}
		case reverseproxy.TargetTypeHost, reverseproxy.TargetTypeSubnet, reverseproxy.TargetTypeDomain:
			if _, err := transaction.GetNetworkResourceByID(ctx, store.LockingStrengthShare, accountID, target.TargetId); err != nil {
				if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
					return status.Errorf(status.InvalidArgument, "resource target %q not found in account", target.TargetId)
				}
				return fmt.Errorf("look up resource target %q: %w", target.TargetId, err)
			}
		}
	}
	return nil
}

// validateTLSTargetReference checks that the TLS target ID references an existing peer or resource.
func validateTLSTargetReference(ctx context.Context, transaction store.Store, accountID string, service *reverseproxy.Service) error {
	if service.TLSTargetID == "" {
		return nil
	}
	switch service.TLSTargetType {
	case reverseproxy.TargetTypePeer:
		if _, err := transaction.GetPeerByID(ctx, store.LockingStrengthShare, accountID, service.TLSTargetID); err != nil {
			if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
				return status.Errorf(status.InvalidArgument, "TLS peer target %q not found in account", service.TLSTargetID)
			}
			return fmt.Errorf("look up TLS peer target %q: %w", service.TLSTargetID, err)
		}
	case reverseproxy.TargetTypeHost, reverseproxy.TargetTypeSubnet:
		if _, err := transaction.GetNetworkResourceByID(ctx, store.LockingStrengthShare, accountID, service.TLSTargetID); err != nil {
			if sErr, ok := status.FromError(err); ok && sErr.Type() == status.NotFound {
				return status.Errorf(status.InvalidArgument, "TLS resource target %q not found in account", service.TLSTargetID)
			}
			return fmt.Errorf("look up TLS resource target %q: %w", service.TLSTargetID, err)
		}
	}
	return nil
}

func (m *managerImpl) DeleteService(ctx context.Context, accountID, userID, serviceID string) error {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Delete)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	if !ok {
		return status.NewPermissionDeniedError()
	}

	var service *reverseproxy.Service
	err = m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var err error
		service, err = transaction.GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID)
		if err != nil {
			return err
		}

		if err = transaction.DeleteService(ctx, accountID, serviceID); err != nil {
			return fmt.Errorf("failed to delete service: %w", err)
		}

		return nil
	})
	if err != nil {
		return err
	}

	if service.Source == reverseproxy.SourceEphemeral {
		m.exposeTracker.UntrackExpose(service.SourcePeer, service.Domain)
	}

	m.accountManager.StoreEvent(ctx, userID, serviceID, accountID, activity.ServiceDeleted, service.EventMeta())

	m.sendServiceUpdate(service, reverseproxy.Delete, service.ProxyCluster, "")

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

func (m *managerImpl) DeleteAllServices(ctx context.Context, accountID, userID string) error {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Delete)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	if !ok {
		return status.NewPermissionDeniedError()
	}

	var services []*reverseproxy.Service
	err = m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var err error
		services, err = transaction.GetServicesByAccountID(ctx, store.LockingStrengthUpdate, accountID)
		if err != nil {
			return err
		}

		for _, service := range services {
			if err = transaction.DeleteService(ctx, accountID, service.ID); err != nil {
				return fmt.Errorf("failed to delete service: %w", err)
			}
		}

		return nil
	})
	if err != nil {
		return err
	}

	clusterMappings := make(map[string][]*proto.ProxyMapping)
	oidcCfg := m.proxyGRPCServer.GetOIDCValidationConfig()

	for _, service := range services {
		if service.Source == reverseproxy.SourceEphemeral {
			m.exposeTracker.UntrackExpose(service.SourcePeer, service.Domain)
		}
		m.accountManager.StoreEvent(ctx, userID, service.ID, accountID, activity.ServiceDeleted, service.EventMeta())
		mapping := service.ToProtoMapping(reverseproxy.Delete, "", oidcCfg)
		clusterMappings[service.ProxyCluster] = append(clusterMappings[service.ProxyCluster], mapping)
	}

	for cluster, mappings := range clusterMappings {
		m.sendMappingsToCluster(mappings, cluster)
	}

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

// SetCertificateIssuedAt sets the certificate issued timestamp to the current time.
// Call this when receiving a gRPC notification that the certificate was issued.
func (m *managerImpl) SetCertificateIssuedAt(ctx context.Context, accountID, serviceID string) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		service, err := transaction.GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID)
		if err != nil {
			return fmt.Errorf("failed to get service: %w", err)
		}

		now := time.Now()
		service.Meta.CertificateIssuedAt = &now

		if err = transaction.UpdateService(ctx, service); err != nil {
			return fmt.Errorf("failed to update service certificate timestamp: %w", err)
		}

		return nil
	})
}

// SetStatus updates the status of the service (e.g., "active", "tunnel_not_created", etc.)
func (m *managerImpl) SetStatus(ctx context.Context, accountID, serviceID string, status reverseproxy.ProxyStatus) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		service, err := transaction.GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID)
		if err != nil {
			return fmt.Errorf("failed to get service: %w", err)
		}

		service.Meta.Status = string(status)

		if err = transaction.UpdateService(ctx, service); err != nil {
			return fmt.Errorf("failed to update service status: %w", err)
		}

		return nil
	})
}

func (m *managerImpl) ReloadService(ctx context.Context, accountID, serviceID string) error {
	service, err := m.store.GetServiceByID(ctx, store.LockingStrengthNone, accountID, serviceID)
	if err != nil {
		return fmt.Errorf("failed to get service: %w", err)
	}

	err = m.replaceHostByLookup(ctx, accountID, service)
	if err != nil {
		return fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
	}

	m.sendServiceUpdate(service, reverseproxy.Update, service.ProxyCluster, "")

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

func (m *managerImpl) ReloadAllServicesForAccount(ctx context.Context, accountID string) error {
	services, err := m.store.GetAccountServices(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return fmt.Errorf("failed to get services: %w", err)
	}

	clusterMappings := make(map[string][]*proto.ProxyMapping)
	oidcCfg := m.proxyGRPCServer.GetOIDCValidationConfig()

	for _, service := range services {
		err = m.replaceHostByLookup(ctx, accountID, service)
		if err != nil {
			return fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
		}
		mapping := service.ToProtoMapping(reverseproxy.Update, "", oidcCfg)
		clusterMappings[service.ProxyCluster] = append(clusterMappings[service.ProxyCluster], mapping)
	}

	for cluster, mappings := range clusterMappings {
		m.sendMappingsToCluster(mappings, cluster)
	}

	return nil
}

func (m *managerImpl) GetGlobalServices(ctx context.Context) ([]*reverseproxy.Service, error) {
	services, err := m.store.GetServices(ctx, store.LockingStrengthNone)
	if err != nil {
		return nil, fmt.Errorf("failed to get services: %w", err)
	}

	for _, service := range services {
		err = m.replaceHostByLookup(ctx, service.AccountID, service)
		if err != nil {
			return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
		}
	}

	return services, nil
}

func (m *managerImpl) GetServiceByID(ctx context.Context, accountID, serviceID string) (*reverseproxy.Service, error) {
	service, err := m.store.GetServiceByID(ctx, store.LockingStrengthNone, accountID, serviceID)
	if err != nil {
		return nil, fmt.Errorf("failed to get service: %w", err)
	}

	err = m.replaceHostByLookup(ctx, accountID, service)
	if err != nil {
		return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
	}

	return service, nil
}

func (m *managerImpl) GetAccountServices(ctx context.Context, accountID string) ([]*reverseproxy.Service, error) {
	services, err := m.store.GetAccountServices(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, fmt.Errorf("failed to get services: %w", err)
	}

	for _, service := range services {
		err = m.replaceHostByLookup(ctx, accountID, service)
		if err != nil {
			return nil, fmt.Errorf("failed to replace host by lookup for service %s: %w", service.ID, err)
		}
	}

	return services, nil
}

func (m *managerImpl) GetServiceIDByTargetID(ctx context.Context, accountID string, resourceID string) (string, error) {
	target, err := m.store.GetServiceTargetByTargetID(ctx, store.LockingStrengthNone, accountID, resourceID)
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Type() == status.NotFound {
			return "", nil
		}
		return "", fmt.Errorf("failed to get service target by resource ID: %w", err)
	}

	if target == nil {
		return "", nil
	}

	return target.ServiceID, nil
}

// validateExposePermission checks whether the peer is allowed to use the expose feature.
// It verifies the account has peer expose enabled and that the peer belongs to an allowed group.
func (m *managerImpl) validateExposePermission(ctx context.Context, accountID, peerID string) error {
	settings, err := m.store.GetAccountSettings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get account settings: %v", err)
		return status.Errorf(status.Internal, "get account settings: %v", err)
	}

	if !settings.PeerExposeEnabled {
		return status.Errorf(status.PermissionDenied, "peer expose is not enabled for this account")
	}

	if len(settings.PeerExposeGroups) == 0 {
		return status.Errorf(status.PermissionDenied, "no group is set for peer expose")
	}

	peerGroupIDs, err := m.store.GetPeerGroupIDs(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		log.WithContext(ctx).Errorf("failed to get peer group IDs: %v", err)
		return status.Errorf(status.Internal, "get peer groups: %v", err)
	}

	for _, pg := range peerGroupIDs {
		if slices.Contains(settings.PeerExposeGroups, pg) {
			return nil
		}
	}

	return status.Errorf(status.PermissionDenied, "peer is not in an allowed expose group")
}

// CreateServiceFromPeer creates a service or port mapping initiated by a peer expose request.
// For TCP/UDP protocols, it creates a PortMapping; for HTTP/HTTPS/TLS, it creates a Service.
func (m *managerImpl) CreateServiceFromPeer(ctx context.Context, accountID, peerID string, req *reverseproxy.ExposeServiceRequest) (*reverseproxy.ExposeServiceResponse, error) {
	if err := req.Validate(); err != nil {
		return nil, status.Errorf(status.InvalidArgument, "validate expose request: %v", err)
	}

	if req.IsL4Protocol() {
		return m.createPortMappingFromPeer(ctx, accountID, peerID, req)
	}

	if err := m.validateExposePermission(ctx, accountID, peerID); err != nil {
		return nil, err
	}

	serviceName, err := reverseproxy.GenerateExposeName(req.NamePrefix)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "generate service name: %v", err)
	}

	service := req.ToService(accountID, peerID, serviceName)
	service.Source = reverseproxy.SourceEphemeral

	if service.Domain == "" {
		domain, err := m.buildRandomDomain(service.Name)
		if err != nil {
			return nil, fmt.Errorf("build random domain for service %s: %w", service.Name, err)
		}
		service.Domain = domain
	}

	if service.Auth.BearerAuth != nil && service.Auth.BearerAuth.Enabled {
		groupIDs, err := m.getGroupIDsFromNames(ctx, accountID, service.Auth.BearerAuth.DistributionGroups)
		if err != nil {
			return nil, fmt.Errorf("get group ids for service %s: %w", service.Name, err)
		}
		service.Auth.BearerAuth.DistributionGroups = groupIDs
	}

	if err := m.initializeServiceForCreate(ctx, accountID, service); err != nil {
		return nil, err
	}

	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	service.Meta.LastRenewedAt = &now
	service.SourcePeer = peerID

	if err := m.persistNewService(ctx, accountID, service); err != nil {
		return nil, err
	}

	alreadyTracked, allowed := m.exposeTracker.TrackExposeIfAllowed(peerID, service.Domain, accountID, false)
	if alreadyTracked {
		if err := m.deleteServiceFromPeer(ctx, accountID, peerID, service.Domain, false); err != nil {
			log.WithContext(ctx).Debugf("failed to delete duplicate expose service for domain %s: %v", service.Domain, err)
		}
		return nil, status.Errorf(status.AlreadyExists, "peer already has an active expose session for this domain")
	}
	if !allowed {
		if err := m.deleteServiceFromPeer(ctx, accountID, peerID, service.Domain, false); err != nil {
			log.WithContext(ctx).Debugf("failed to delete service after limit exceeded for domain %s: %v", service.Domain, err)
		}
		return nil, status.Errorf(status.PreconditionFailed, "peer has reached the maximum number of active expose sessions (%d)", maxExposesPerPeer)
	}

	meta := addPeerInfoToEventMeta(service.EventMeta(), peer)
	m.accountManager.StoreEvent(ctx, peerID, service.ID, accountID, activity.PeerServiceExposed, meta)

	if err := m.replaceHostByLookup(ctx, accountID, service); err != nil {
		return nil, fmt.Errorf("replace host by lookup for service %s: %w", service.ID, err)
	}

	m.sendServiceUpdate(service, reverseproxy.Create, service.ProxyCluster, "")
	m.accountManager.UpdateAccountPeers(ctx, accountID)

	resp := &reverseproxy.ExposeServiceResponse{
		ServiceName: service.Name,
		Domain:      service.Domain,
	}
	switch {
	case service.TLSTargetID != "":
		resp.ServiceURL = fmt.Sprintf("%s:%d", service.Domain, service.TLSListenPort)
	case len(service.Targets) > 0:
		resp.ServiceURL = "https://" + service.Domain
	}
	return resp, nil
}

// createPortMappingFromPeer creates a PortMapping for TCP/UDP expose requests.
func (m *managerImpl) createPortMappingFromPeer(ctx context.Context, accountID, peerID string, req *reverseproxy.ExposeServiceRequest) (*reverseproxy.ExposeServiceResponse, error) {
	if err := m.validateExposePermission(ctx, accountID, peerID); err != nil {
		return nil, err
	}

	serviceName, err := reverseproxy.GenerateExposeName(req.NamePrefix)
	if err != nil {
		return nil, status.Errorf(status.InvalidArgument, "generate service name: %v", err)
	}

	pm := exposeRequestToPortMapping(req, accountID, peerID, serviceName)

	if pm.ProxyCluster == "" {
		cluster, err := m.resolveDefaultCluster()
		if err != nil {
			return nil, fmt.Errorf("resolve default cluster for port mapping: %w", err)
		}
		pm.ProxyCluster = cluster
	}

	if err := m.resolvePortMappingTarget(ctx, accountID, pm); err != nil {
		return nil, err
	}

	if err := m.persistNewPortMapping(ctx, pm); err != nil {
		return nil, err
	}

	alreadyTracked, allowed := m.exposeTracker.TrackExposeIfAllowed(peerID, pm.ID, accountID, true)
	if alreadyTracked {
		if err := m.deletePortMappingFromPeer(ctx, accountID, pm.ID); err != nil {
			log.WithContext(ctx).Debugf("delete duplicate expose port mapping %s: %v", pm.ID, err)
		}
		return nil, status.Errorf(status.AlreadyExists, "peer already has an active expose session for this port")
	}
	if !allowed {
		if err := m.deletePortMappingFromPeer(ctx, accountID, pm.ID); err != nil {
			log.WithContext(ctx).Debugf("delete port mapping after limit exceeded %s: %v", pm.ID, err)
		}
		return nil, status.Errorf(status.PreconditionFailed, "peer has reached the maximum number of active expose sessions (%d)", maxExposesPerPeer)
	}

	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		log.WithContext(ctx).Debugf("get peer %s for event metadata: %v", peerID, err)
	}
	meta := addPeerInfoToEventMeta(pm.EventMeta(), peer)
	m.accountManager.StoreEvent(ctx, peerID, pm.ID, accountID, activity.PortMappingCreated, meta)

	m.proxyGRPCServer.SendPortMappingUpdateToCluster(
		pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, ""),
		pm.ProxyCluster,
	)

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return &reverseproxy.ExposeServiceResponse{
		ServiceName: pm.Name,
		ServiceURL:  fmt.Sprintf("%s:%d", pm.ProxyCluster, pm.ListenPort),
		Domain:      pm.ID,
	}, nil
}

func (m *managerImpl) persistNewPortMapping(ctx context.Context, pm *portmapping.PortMapping) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		existing, err := transaction.GetPortMappingsByClusterAndPort(ctx, store.LockingStrengthUpdate, pm.ProxyCluster, pm.Protocol, pm.ListenPort)
		if err != nil {
			return fmt.Errorf("query port mapping conflicts: %w", err)
		}
		for _, e := range existing {
			if e.ID == pm.ID {
				continue
			}
			return status.Errorf(status.AlreadyExists,
				"%s port %d is already in use by port mapping %q on cluster %s",
				pm.Protocol, pm.ListenPort, e.Name, pm.ProxyCluster)
		}

		if err := transaction.CreatePortMapping(ctx, pm); err != nil {
			return fmt.Errorf("create port mapping: %w", err)
		}
		return nil
	})
}

// exposeRequestToPortMapping builds a PortMapping from an expose request.
func exposeRequestToPortMapping(req *reverseproxy.ExposeServiceRequest, accountID, peerID, name string) *portmapping.PortMapping {
	listenPort := req.Port
	if req.ListenPort > 0 {
		listenPort = req.ListenPort
	}

	protocol := portmapping.ProtocolTCP
	if req.Protocol == "udp" {
		protocol = portmapping.ProtocolUDP
	}

	pm := &portmapping.PortMapping{
		AccountID:    accountID,
		Name:         name,
		Protocol:     protocol,
		ListenPort:   listenPort,
		TargetID:     peerID,
		TargetType:   reverseproxy.TargetTypePeer,
		TargetPort:   req.Port,
		ProxyCluster: req.Cluster,
		Enabled:      true,
	}

	pm.InitNewRecord()

	return pm
}

// resolvePortMappingTarget resolves the peer IP for the port mapping target.
func (m *managerImpl) resolvePortMappingTarget(ctx context.Context, accountID string, pm *portmapping.PortMapping) error {
	port := strconv.FormatUint(uint64(pm.TargetPort), 10)

	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, pm.TargetID)
	if err != nil {
		return fmt.Errorf("resolve peer %s: %w", pm.TargetID, err)
	}
	pm.ResolvedAddress = net.JoinHostPort(peer.IP.String(), port)

	return nil
}

// deletePortMappingFromPeer deletes a peer-initiated port mapping by ID.
func (m *managerImpl) deletePortMappingFromPeer(ctx context.Context, accountID, portMappingID string) error {
	var pm *portmapping.PortMapping
	err := m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var txErr error
		pm, txErr = transaction.GetPortMappingByID(ctx, store.LockingStrengthUpdate, accountID, portMappingID)
		if txErr != nil {
			return txErr
		}

		if txErr = transaction.DeletePortMapping(ctx, accountID, portMappingID); txErr != nil {
			return fmt.Errorf("delete port mapping: %w", txErr)
		}
		return nil
	})
	if err != nil {
		return err
	}

	m.proxyGRPCServer.SendPortMappingUpdateToCluster(
		pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, ""),
		pm.ProxyCluster,
	)

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

func (m *managerImpl) getGroupIDsFromNames(ctx context.Context, accountID string, groupNames []string) ([]string, error) {
	if len(groupNames) == 0 {
		return []string{}, fmt.Errorf("no group names provided")
	}
	groupIDs := make([]string, 0, len(groupNames))
	for _, groupName := range groupNames {
		g, err := m.accountManager.GetGroupByName(ctx, groupName, accountID)
		if err != nil {
			return nil, fmt.Errorf("failed to get group by name %s: %w", groupName, err)
		}
		groupIDs = append(groupIDs, g.ID)
	}
	return groupIDs, nil
}

func (m *managerImpl) buildRandomDomain(name string) (string, error) {
	if m.clusterDeriver == nil {
		return "", fmt.Errorf("unable to get random domain")
	}
	clusterDomains := m.clusterDeriver.GetClusterDomains()
	if len(clusterDomains) == 0 {
		return "", fmt.Errorf("no cluster domains found for service %s", name)
	}
	index := rand.IntN(len(clusterDomains))
	domain := name + "." + clusterDomains[index]
	return domain, nil
}

// resolveDefaultCluster returns the first available cluster address.
func (m *managerImpl) resolveDefaultCluster() (string, error) {
	if m.clusterDeriver == nil {
		return "", fmt.Errorf("no cluster deriver available")
	}
	domains := m.clusterDeriver.GetClusterDomains()
	if len(domains) == 0 {
		return "", fmt.Errorf("no cluster domains available")
	}
	return domains[0], nil
}

// RenewServiceFromPeer renews the in-memory TTL tracker for the peer's expose session.
// The domain parameter is the service domain for HTTP/HTTPS/TLS, or the port mapping ID for TCP/UDP.
func (m *managerImpl) RenewServiceFromPeer(_ context.Context, _, peerID, domain string) error {
	if !m.exposeTracker.RenewTrackedExpose(peerID, domain) {
		return status.Errorf(status.NotFound, "no active expose session for domain %s", domain)
	}
	return nil
}

// StopServiceFromPeer stops a peer's active expose session by untracking and deleting the service or port mapping.
// The domain parameter is the service domain for HTTP/HTTPS/TLS, or the port mapping ID for TCP/UDP.
func (m *managerImpl) StopServiceFromPeer(ctx context.Context, accountID, peerID, domain string) error {
	isPortMapping := m.exposeTracker.IsPortMapping(peerID, domain)

	if isPortMapping {
		if err := m.deletePortMappingFromPeer(ctx, accountID, domain); err != nil {
			return fmt.Errorf("delete peer-exposed port mapping %s: %w", domain, err)
		}
	} else {
		if err := m.deleteServiceFromPeer(ctx, accountID, peerID, domain, false); err != nil {
			return fmt.Errorf("delete peer-exposed service %s: %w", domain, err)
		}
	}

	if !m.exposeTracker.StopTrackedExpose(peerID, domain) {
		log.WithContext(ctx).Warnf("expose tracker entry for %s already removed", domain)
	}

	return nil
}

// deleteServiceFromPeer deletes a peer-initiated service identified by domain.
// When expired is true, the activity is recorded as PeerServiceExposeExpired instead of PeerServiceUnexposed.
func (m *managerImpl) deleteServiceFromPeer(ctx context.Context, accountID, peerID, domain string, expired bool) error {
	service, err := m.lookupPeerService(ctx, accountID, peerID, domain)
	if err != nil {
		return err
	}

	activityCode := activity.PeerServiceUnexposed
	if expired {
		activityCode = activity.PeerServiceExposeExpired
	}
	return m.deletePeerService(ctx, accountID, peerID, service.ID, activityCode)
}

// lookupPeerService finds a peer-initiated service by domain and validates ownership.
func (m *managerImpl) lookupPeerService(ctx context.Context, accountID, peerID, domain string) (*reverseproxy.Service, error) {
	service, err := m.store.GetServiceByDomain(ctx, accountID, domain)
	if err != nil {
		return nil, err
	}

	if service.Source != reverseproxy.SourceEphemeral {
		return nil, status.Errorf(status.PermissionDenied, "cannot operate on API-created service via peer expose")
	}

	if service.SourcePeer != peerID {
		return nil, status.Errorf(status.PermissionDenied, "cannot operate on service exposed by another peer")
	}

	return service, nil
}

func (m *managerImpl) deletePeerService(ctx context.Context, accountID, peerID, serviceID string, activityCode activity.Activity) error {
	var service *reverseproxy.Service
	err := m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		var err error
		service, err = transaction.GetServiceByID(ctx, store.LockingStrengthUpdate, accountID, serviceID)
		if err != nil {
			return err
		}

		if service.Source != reverseproxy.SourceEphemeral {
			return status.Errorf(status.PermissionDenied, "cannot delete API-created service via peer expose")
		}

		if service.SourcePeer != peerID {
			return status.Errorf(status.PermissionDenied, "cannot delete service exposed by another peer")
		}

		if err = transaction.DeleteService(ctx, accountID, serviceID); err != nil {
			return fmt.Errorf("delete service: %w", err)
		}

		return nil
	})
	if err != nil {
		return err
	}

	peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, peerID)
	if err != nil {
		log.WithContext(ctx).Debugf("failed to get peer %s for event metadata: %v", peerID, err)
		peer = nil
	}

	meta := addPeerInfoToEventMeta(service.EventMeta(), peer)

	m.accountManager.StoreEvent(ctx, peerID, serviceID, accountID, activityCode, meta)

	m.sendServiceUpdate(service, reverseproxy.Delete, service.ProxyCluster, "")

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

func addPeerInfoToEventMeta(meta map[string]any, peer *nbpeer.Peer) map[string]any {
	if peer == nil {
		return meta
	}
	meta["peer_name"] = peer.Name
	if peer.IP != nil {
		meta["peer_ip"] = peer.IP.String()
	}
	return meta
}
