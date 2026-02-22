package portmapping

import (
	"context"
)

// Manager manages PortMapping CRUD operations.
type Manager interface {
	GetAll(ctx context.Context, accountID, userID string) ([]*PortMapping, error)
	Get(ctx context.Context, accountID, userID, portMappingID string) (*PortMapping, error)
	Create(ctx context.Context, accountID, userID string, pm *PortMapping) (*PortMapping, error)
	Update(ctx context.Context, accountID, userID string, pm *PortMapping) (*PortMapping, error)
	Delete(ctx context.Context, accountID, userID, portMappingID string) error
	GetGlobalPortMappings(ctx context.Context) ([]*PortMapping, error)
	GetAccountPortMappings(ctx context.Context, accountID string) ([]*PortMapping, error)
	SetStatus(ctx context.Context, accountID, portMappingID string, status Status) error
}
