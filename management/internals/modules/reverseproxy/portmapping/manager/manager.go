package manager

import (
	"context"
	"fmt"
	"net"
	"strconv"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy"
	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/portmapping"
	nbgrpc "github.com/netbirdio/netbird/management/internals/shared/grpc"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

type managerImpl struct {
	store              store.Store
	accountManager     account.Manager
	permissionsManager permissions.Manager
	proxyGRPCServer    *nbgrpc.ProxyServiceServer
}

// NewManager creates a new port mapping manager.
func NewManager(store store.Store, accountManager account.Manager, permissionsManager permissions.Manager, proxyGRPCServer *nbgrpc.ProxyServiceServer) portmapping.Manager {
	return &managerImpl{
		store:              store,
		accountManager:     accountManager,
		permissionsManager: permissionsManager,
		proxyGRPCServer:    proxyGRPCServer,
	}
}

func (m *managerImpl) GetAll(ctx context.Context, accountID, userID string) ([]*portmapping.PortMapping, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	pms, err := m.store.GetAccountPortMappings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}

	m.resolveAll(ctx, accountID, pms)

	return pms, nil
}

func (m *managerImpl) Get(ctx context.Context, accountID, userID, portMappingID string) (*portmapping.PortMapping, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Read)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	pm, err := m.store.GetPortMappingByID(ctx, store.LockingStrengthNone, accountID, portMappingID)
	if err != nil {
		return nil, err
	}

	if err := m.resolveTargetAddress(ctx, accountID, pm); err != nil {
		log.WithContext(ctx).Warnf("resolve target for port mapping %s: %v", pm.ID, err)
	}

	return pm, nil
}

func (m *managerImpl) Create(ctx context.Context, accountID, userID string, pm *portmapping.PortMapping) (*portmapping.PortMapping, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Create)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	pm.AccountID = accountID
	pm.InitNewRecord()

	if err := m.resolveTargetAddress(ctx, accountID, pm); err != nil {
		return nil, err
	}

	if err := m.checkClusterCapabilities(ctx, pm); err != nil {
		return nil, err
	}

	if err := m.persistNewPortMapping(ctx, pm); err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, pm.ID, accountID, activity.PortMappingCreated, pm.EventMeta())

	m.proxyGRPCServer.SendPortMappingUpdateToCluster(
		pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, ""),
		pm.ProxyCluster,
	)

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return pm, nil
}

func (m *managerImpl) persistNewPortMapping(ctx context.Context, pm *portmapping.PortMapping) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		if err := m.checkPortConflict(ctx, transaction, pm); err != nil {
			return err
		}

		if err := transaction.CreatePortMapping(ctx, pm); err != nil {
			return fmt.Errorf("create port mapping: %w", err)
		}

		return nil
	})
}

func (m *managerImpl) Update(ctx context.Context, accountID, userID string, pm *portmapping.PortMapping) (*portmapping.PortMapping, error) {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Update)
	if err != nil {
		return nil, status.NewPermissionValidationError(err)
	}
	if !ok {
		return nil, status.NewPermissionDeniedError()
	}

	if err := m.resolveTargetAddress(ctx, accountID, pm); err != nil {
		return nil, err
	}

	updateInfo, err := m.persistPortMappingUpdate(ctx, accountID, pm)
	if err != nil {
		return nil, err
	}

	m.accountManager.StoreEvent(ctx, userID, pm.ID, accountID, activity.PortMappingUpdated, pm.EventMeta())

	m.sendPortMappingUpdateNotification(pm, updateInfo)
	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return pm, nil
}

type portMappingUpdateInfo struct {
	oldCluster     string
	enabledChanged bool
	clusterChanged bool
}

func (m *managerImpl) persistPortMappingUpdate(ctx context.Context, accountID string, pm *portmapping.PortMapping) (*portMappingUpdateInfo, error) {
	var info portMappingUpdateInfo
	err := m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		existing, txErr := transaction.GetPortMappingByID(ctx, store.LockingStrengthUpdate, accountID, pm.ID)
		if txErr != nil {
			return txErr
		}

		pm.Meta = existing.Meta
		pm.Meta.Status = portmapping.StatusPending
		info.oldCluster = existing.ProxyCluster
		info.enabledChanged = existing.Enabled != pm.Enabled

		// Preserve ProxyCluster when not explicitly set in the update request.
		if pm.ProxyCluster == "" {
			pm.ProxyCluster = existing.ProxyCluster
		}
		info.clusterChanged = existing.ProxyCluster != pm.ProxyCluster

		endpointsChanged := existing.Protocol != pm.Protocol ||
			existing.ListenPort != pm.ListenPort ||
			existing.TargetID != pm.TargetID ||
			existing.TargetType != pm.TargetType ||
			existing.TargetPort != pm.TargetPort
		if endpointsChanged || info.clusterChanged {
			if txErr := m.checkClusterCapabilities(ctx, pm); txErr != nil {
				return txErr
			}
			if txErr := m.checkPortConflict(ctx, transaction, pm); txErr != nil {
				return txErr
			}
		}

		if txErr := transaction.UpdatePortMapping(ctx, pm); txErr != nil {
			return fmt.Errorf("update port mapping: %w", txErr)
		}

		return nil
	})
	return &info, err
}

func (m *managerImpl) sendPortMappingUpdateNotification(pm *portmapping.PortMapping, info *portMappingUpdateInfo) {
	switch {
	case info.clusterChanged:
		m.proxyGRPCServer.SendPortMappingUpdateToCluster(
			pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, ""),
			info.oldCluster,
		)
		if pm.Enabled {
			m.proxyGRPCServer.SendPortMappingUpdateToCluster(
				pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, ""),
				pm.ProxyCluster,
			)
		}
	case !pm.Enabled && info.enabledChanged:
		m.proxyGRPCServer.SendPortMappingUpdateToCluster(
			pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, ""),
			pm.ProxyCluster,
		)
	case pm.Enabled && info.enabledChanged:
		m.proxyGRPCServer.SendPortMappingUpdateToCluster(
			pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_CREATED, ""),
			pm.ProxyCluster,
		)
	default:
		m.proxyGRPCServer.SendPortMappingUpdateToCluster(
			pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_MODIFIED, ""),
			pm.ProxyCluster,
		)
	}
}

func (m *managerImpl) Delete(ctx context.Context, accountID, userID, portMappingID string) error {
	ok, err := m.permissionsManager.ValidateUserPermissions(ctx, accountID, userID, modules.Services, operations.Delete)
	if err != nil {
		return status.NewPermissionValidationError(err)
	}
	if !ok {
		return status.NewPermissionDeniedError()
	}

	var pm *portmapping.PortMapping
	err = m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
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

	m.accountManager.StoreEvent(ctx, userID, portMappingID, accountID, activity.PortMappingDeleted, pm.EventMeta())

	m.proxyGRPCServer.SendPortMappingUpdateToCluster(
		pm.ToProto(proto.ProxyMappingUpdateType_UPDATE_TYPE_REMOVED, ""),
		pm.ProxyCluster,
	)

	m.accountManager.UpdateAccountPeers(ctx, accountID)

	return nil
}

func (m *managerImpl) GetGlobalPortMappings(ctx context.Context) ([]*portmapping.PortMapping, error) {
	pms, err := m.store.GetAllPortMappings(ctx, store.LockingStrengthNone)
	if err != nil {
		return nil, err
	}

	// Global call has no single accountID; resolve per-mapping.
	for _, pm := range pms {
		if err := m.resolveTargetAddress(ctx, pm.AccountID, pm); err != nil {
			log.WithContext(ctx).Debugf("resolve target for port mapping %s: %v", pm.ID, err)
		}
	}

	return pms, nil
}

func (m *managerImpl) GetAccountPortMappings(ctx context.Context, accountID string) ([]*portmapping.PortMapping, error) {
	pms, err := m.store.GetAccountPortMappings(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return nil, err
	}

	m.resolveAll(ctx, accountID, pms)

	return pms, nil
}

// SetStatus updates the status of a port mapping.
func (m *managerImpl) SetStatus(ctx context.Context, accountID, portMappingID string, s portmapping.Status) error {
	return m.store.ExecuteInTransaction(ctx, func(transaction store.Store) error {
		pm, err := transaction.GetPortMappingByID(ctx, store.LockingStrengthUpdate, accountID, portMappingID)
		if err != nil {
			return fmt.Errorf("get port mapping: %w", err)
		}

		pm.Meta.Status = s

		if err = transaction.UpdatePortMapping(ctx, pm); err != nil {
			return fmt.Errorf("update port mapping status: %w", err)
		}

		return nil
	})
}

// resolveTargetAddress computes and sets ResolvedAddress from TargetID, TargetType and TargetPort.
func (m *managerImpl) resolveTargetAddress(ctx context.Context, accountID string, pm *portmapping.PortMapping) error {
	if pm.TargetID == "" {
		return nil
	}

	port := strconv.FormatUint(uint64(pm.TargetPort), 10)

	switch pm.TargetType {
	case reverseproxy.TargetTypePeer:
		peer, err := m.store.GetPeerByID(ctx, store.LockingStrengthNone, accountID, pm.TargetID)
		if err != nil {
			return fmt.Errorf("resolve peer %s: %w", pm.TargetID, err)
		}
		pm.ResolvedAddress = net.JoinHostPort(peer.IP.String(), port)
	case reverseproxy.TargetTypeHost:
		resource, err := m.store.GetNetworkResourceByID(ctx, store.LockingStrengthNone, accountID, pm.TargetID)
		if err != nil {
			return fmt.Errorf("resolve resource %s: %w", pm.TargetID, err)
		}
		pm.ResolvedAddress = net.JoinHostPort(resource.Prefix.Addr().String(), port)
	case reverseproxy.TargetTypeSubnet:
		pm.ResolvedAddress = net.JoinHostPort(pm.TargetHost.String(), port)
	default:
		return fmt.Errorf("unsupported target type %q", pm.TargetType)
	}
	return nil
}

func (m *managerImpl) resolveAll(ctx context.Context, accountID string, pms []*portmapping.PortMapping) {
	for _, pm := range pms {
		if err := m.resolveTargetAddress(ctx, accountID, pm); err != nil {
			log.WithContext(ctx).Debugf("resolve target for port mapping %s: %v", pm.ID, err)
		}
	}
}

// checkPortConflict verifies that no other PortMapping occupies the same cluster+protocol+port.
// Cross-resource conflicts (service TLS vs port mapping TCP) are intentionally not checked:
// the proxy router multiplexes TLS (via SNI) and raw TCP (via fallback) on the same port.
func (m *managerImpl) checkPortConflict(ctx context.Context, transaction store.Store, pm *portmapping.PortMapping) error {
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

	return nil
}

func (m *managerImpl) checkClusterCapabilities(ctx context.Context, pm *portmapping.PortMapping) error {
	if m.proxyGRPCServer == nil {
		return nil
	}

	for _, cluster := range m.proxyGRPCServer.GetAvailableClusters() {
		if cluster.Address == pm.ProxyCluster {
			if !cluster.SupportsCustomPorts {
				return status.Errorf(status.PreconditionFailed,
					"cluster %s does not support custom ports for TCP/UDP port mappings",
					pm.ProxyCluster)
			}
			return nil
		}
	}

	// Cluster not connected — allow, deferred rejection at proxy.
	log.WithContext(ctx).Debugf("cluster %s not connected, allowing port mapping creation", pm.ProxyCluster)
	return nil
}
