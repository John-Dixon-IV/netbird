package rest

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/netbirdio/netbird/shared/management/http/api"
)

// PortMappingsAPI APIs for Reverse Proxy Port Mappings, do not use directly
type PortMappingsAPI struct {
	c *Client
}

// List lists all port mappings
func (a *PortMappingsAPI) List(ctx context.Context) ([]api.PortMapping, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/reverse-proxies/port-mappings", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[[]api.PortMapping](resp)
	return ret, err
}

// Get retrieves a port mapping by ID
func (a *PortMappingsAPI) Get(ctx context.Context, portMappingID string) (*api.PortMapping, error) {
	resp, err := a.c.NewRequest(ctx, "GET", "/api/reverse-proxies/port-mappings/"+portMappingID, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.PortMapping](resp)
	return &ret, err
}

// Create creates a new port mapping
func (a *PortMappingsAPI) Create(ctx context.Context, request api.PostApiReverseProxiesPortMappingsJSONRequestBody) (*api.PortMapping, error) {
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	resp, err := a.c.NewRequest(ctx, "POST", "/api/reverse-proxies/port-mappings", bytes.NewReader(requestBytes), nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.PortMapping](resp)
	return &ret, err
}

// Update updates a port mapping
func (a *PortMappingsAPI) Update(ctx context.Context, portMappingID string, request api.PutApiReverseProxiesPortMappingsPortMappingIdJSONRequestBody) (*api.PortMapping, error) {
	requestBytes, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	resp, err := a.c.NewRequest(ctx, "PUT", "/api/reverse-proxies/port-mappings/"+portMappingID, bytes.NewReader(requestBytes), nil)
	if err != nil {
		return nil, err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}
	ret, err := parseResponse[api.PortMapping](resp)
	return &ret, err
}

// Delete deletes a port mapping
func (a *PortMappingsAPI) Delete(ctx context.Context, portMappingID string) error {
	resp, err := a.c.NewRequest(ctx, "DELETE", "/api/reverse-proxies/port-mappings/"+portMappingID, nil, nil)
	if err != nil {
		return err
	}
	if resp.Body != nil {
		defer resp.Body.Close()
	}

	return nil
}
