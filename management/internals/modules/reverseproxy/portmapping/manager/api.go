package manager

import (
	"encoding/json"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/modules/reverseproxy/portmapping"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/management/http/api"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

type handler struct {
	manager portmapping.Manager
}

// RegisterEndpoints registers port mapping HTTP endpoints on the given router.
func RegisterEndpoints(manager portmapping.Manager, router *mux.Router) {
	h := &handler{manager: manager}
	router.HandleFunc("/reverse-proxies/port-mappings", h.getAll).Methods("GET", "OPTIONS")
	router.HandleFunc("/reverse-proxies/port-mappings", h.create).Methods("POST", "OPTIONS")
	router.HandleFunc("/reverse-proxies/port-mappings/{portMappingId}", h.get).Methods("GET", "OPTIONS")
	router.HandleFunc("/reverse-proxies/port-mappings/{portMappingId}", h.update).Methods("PUT", "OPTIONS")
	router.HandleFunc("/reverse-proxies/port-mappings/{portMappingId}", h.delete).Methods("DELETE", "OPTIONS")
}

func (h *handler) getAll(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	all, err := h.manager.GetAll(r.Context(), userAuth.AccountId, userAuth.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	resp := make([]*api.PortMapping, 0, len(all))
	for _, pm := range all {
		resp = append(resp, pm.ToAPIResponse())
	}

	util.WriteJSONObject(r.Context(), w, resp)
}

func (h *handler) create(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	var req api.PortMappingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	pm := new(portmapping.PortMapping)
	if err := pm.FromAPIRequest(&req, userAuth.AccountId); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}

	if err := pm.Validate(); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}

	created, err := h.manager.Create(r.Context(), userAuth.AccountId, userAuth.UserId, pm)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, created.ToAPIResponse())
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	pmID := mux.Vars(r)["portMappingId"]
	if pmID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "port mapping ID is required"), w)
		return
	}

	pm, err := h.manager.Get(r.Context(), userAuth.AccountId, userAuth.UserId, pmID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, pm.ToAPIResponse())
}

func (h *handler) update(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	pmID := mux.Vars(r)["portMappingId"]
	if pmID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "port mapping ID is required"), w)
		return
	}

	var req api.PortMappingRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}

	pm := new(portmapping.PortMapping)
	pm.ID = pmID
	if err := pm.FromAPIRequest(&req, userAuth.AccountId); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}

	if err := pm.Validate(); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "%s", err.Error()), w)
		return
	}

	updated, err := h.manager.Update(r.Context(), userAuth.AccountId, userAuth.UserId, pm)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, updated.ToAPIResponse())
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	userAuth, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	pmID := mux.Vars(r)["portMappingId"]
	if pmID == "" {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "port mapping ID is required"), w)
		return
	}

	if err := h.manager.Delete(r.Context(), userAuth.AccountId, userAuth.UserId, pmID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	util.WriteJSONObject(r.Context(), w, util.EmptyObject{})
}
