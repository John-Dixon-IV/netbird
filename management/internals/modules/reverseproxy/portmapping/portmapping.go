package portmapping

import (
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/rs/xid"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// Status represents the lifecycle state of a port mapping.
type Status string

const (
	StatusPending          Status = "pending"
	StatusActive           Status = "active"
	StatusTunnelNotCreated Status = "tunnel_not_created"
	StatusError            Status = "error"
)

// Protocol identifies the transport protocol for a port mapping.
type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// PortMappingMeta contains metadata for a PortMapping.
type PortMappingMeta struct {
	CreatedAt time.Time
	Status    Status
}

// PortMapping represents a standalone L4 TCP or UDP port forward: cluster:port:protocol -> target_address.
type PortMapping struct {
	ID               string `gorm:"primaryKey"`
	AccountID        string `gorm:"index"`
	Name             string
	ProxyCluster     string `gorm:"index"`
	Protocol         Protocol
	ListenPort       uint16
	PortAutoAssigned bool
	TargetID         string                  `gorm:"index"`
	TargetType       reverseproxy.TargetType `gorm:"index"`
	TargetPort       uint16
	TargetHost       netip.Addr `gorm:"serializer:json"`
	ResolvedAddress  string     `gorm:"-"`
	ProxyProtocol    bool
	Enabled          bool
	Meta             PortMappingMeta `gorm:"embedded;embeddedPrefix:meta_"`
}

// InitNewRecord generates a new unique ID and resets metadata for a newly created PortMapping.
func (pm *PortMapping) InitNewRecord() {
	pm.ID = xid.New().String()
	pm.Meta = PortMappingMeta{
		CreatedAt: time.Now(),
		Status:    StatusPending,
	}
}

// Validate checks business rules for a PortMapping.
func (pm *PortMapping) Validate() error {
	if pm.Name == "" {
		return errors.New("name is required")
	}
	if len(pm.Name) > 255 {
		return errors.New("name exceeds maximum length of 255 characters")
	}

	if pm.Protocol != ProtocolTCP && pm.Protocol != ProtocolUDP {
		return errors.New("protocol must be tcp or udp")
	}

	// ListenPort == 0 is allowed and means auto-assign.

	if pm.TargetID == "" {
		return errors.New("target_id is required")
	}

	switch pm.TargetType {
	case reverseproxy.TargetTypePeer, reverseproxy.TargetTypeHost:
	case reverseproxy.TargetTypeSubnet:
		if !pm.TargetHost.IsValid() {
			return errors.New("target_host is required for subnet targets")
		}
	default:
		return fmt.Errorf("target_type must be %q, %q, or %q", reverseproxy.TargetTypePeer, reverseproxy.TargetTypeHost, reverseproxy.TargetTypeSubnet)
	}

	if pm.TargetPort == 0 {
		return errors.New("target_port must be between 1 and 65535")
	}

	if pm.ProxyCluster == "" {
		return errors.New("proxy_cluster is required")
	}

	return nil
}

// ToAPIResponse converts to the API response model.
func (pm *PortMapping) ToAPIResponse() *api.PortMapping {
	resp := &api.PortMapping{
		Id:               pm.ID,
		Name:             pm.Name,
		Protocol:         api.PortMappingProtocol(pm.Protocol),
		ListenPort:       int(pm.ListenPort),
		PortAutoAssigned: &pm.PortAutoAssigned,
		TargetId:         pm.TargetID,
		TargetType:       api.PortMappingTargetType(pm.TargetType),
		TargetPort:       int(pm.TargetPort),
		ProxyProtocol:    &pm.ProxyProtocol,
		Enabled:          pm.Enabled,
		Meta: struct {
			CreatedAt time.Time                 `json:"created_at"`
			Status    api.PortMappingMetaStatus `json:"status"`
		}{
			CreatedAt: pm.Meta.CreatedAt,
			Status:    api.PortMappingMetaStatus(pm.Meta.Status),
		},
	}
	if pm.TargetHost.IsValid() {
		host := pm.TargetHost.String()
		resp.TargetHost = &host
	}
	if pm.ProxyCluster != "" {
		resp.ProxyCluster = &pm.ProxyCluster
	}
	return resp
}

// FromAPIRequest populates from an API request.
func (pm *PortMapping) FromAPIRequest(req *api.PortMappingRequest, accountID string) error {
	pm.AccountID = accountID
	pm.Name = req.Name
	pm.Protocol = Protocol(req.Protocol)
	if req.ListenPort != nil {
		if *req.ListenPort < 0 || *req.ListenPort > 65535 {
			return fmt.Errorf("listen_port %d out of range 0-65535", *req.ListenPort)
		}
		pm.ListenPort = uint16(*req.ListenPort)
	}
	pm.TargetID = req.TargetId
	pm.TargetType = reverseproxy.TargetType(req.TargetType)
	if req.TargetPort < 0 || req.TargetPort > 65535 {
		return fmt.Errorf("target_port %d out of range 0–65535", req.TargetPort)
	}
	pm.TargetPort = uint16(req.TargetPort)
	pm.Enabled = req.Enabled

	if req.TargetHost != nil {
		addr, err := netip.ParseAddr(*req.TargetHost)
		if err != nil {
			return fmt.Errorf("parse target_host %q: %w", *req.TargetHost, err)
		}
		pm.TargetHost = addr
	}

	if req.ProxyProtocol != nil {
		pm.ProxyProtocol = *req.ProxyProtocol
	}

	if req.ProxyCluster != nil {
		pm.ProxyCluster = *req.ProxyCluster
	}
	return nil
}

// ToProto converts to gRPC proto message.
func (pm *PortMapping) ToProto(opType proto.ProxyMappingUpdateType, authToken string) *proto.PortMappingUpdate {
	return &proto.PortMappingUpdate{
		Type:          opType,
		Id:            pm.ID,
		AccountId:     pm.AccountID,
		Name:          pm.Name,
		Protocol:      string(pm.Protocol),
		ListenPort:    int32(pm.ListenPort),
		TargetAddress: pm.ResolvedAddress,
		ProxyProtocol: pm.ProxyProtocol,
		AuthToken:     authToken,
		TargetId:      pm.TargetID,
		TargetType:    string(pm.TargetType),
		TargetPort:    int32(pm.TargetPort),
	}
}

// Copy returns a deep copy of the PortMapping.
func (pm *PortMapping) Copy() *PortMapping {
	return &PortMapping{
		ID:               pm.ID,
		AccountID:        pm.AccountID,
		Name:             pm.Name,
		ProxyCluster:     pm.ProxyCluster,
		Protocol:         pm.Protocol,
		ListenPort:       pm.ListenPort,
		PortAutoAssigned: pm.PortAutoAssigned,
		TargetID:         pm.TargetID,
		TargetType:       pm.TargetType,
		TargetPort:       pm.TargetPort,
		TargetHost:       pm.TargetHost,
		ResolvedAddress:  pm.ResolvedAddress,
		ProxyProtocol:    pm.ProxyProtocol,
		Enabled:          pm.Enabled,
		Meta:             pm.Meta,
	}
}

// EventMeta returns metadata for activity events.
func (pm *PortMapping) EventMeta() map[string]any {
	return map[string]any{
		"name":          pm.Name,
		"protocol":      pm.Protocol,
		"listen_port":   pm.ListenPort,
		"target_id":     pm.TargetID,
		"target_type":   pm.TargetType,
		"target_port":   pm.TargetPort,
		"target_host":   pm.TargetHost,
		"proxy_cluster": pm.ProxyCluster,
	}
}
