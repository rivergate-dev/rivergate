package secrets

import (
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"
	"github.com/rivergate-dev/rivergate/internal/platform/httpx"
)

type createKMSKeyRequest struct {
	Name string `json:"name"`
}

type setKMSKeyStatusRequest struct {
	Status string `json:"status"`
}

type encryptKMSRequest struct {
	Plaintext []byte `json:"plaintext"`
	Context   string `json:"context,omitempty"`
}

type decryptKMSRequest struct {
	Envelope KMSEnvelope `json:"envelope"`
}

type decryptKMSDataKeyRequest struct {
	KeyVersion   uint32 `json:"key_version"`
	DataKeyID    string `json:"data_key_id"`
	EncryptedKey []byte `json:"encrypted_key"`
}

func (h *Handler) listKMSKeys(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListKMSKeys(r.Context(), principal(r), chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) createKMSKey(w http.ResponseWriter, r *http.Request) {
	var input createKMSKeyRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	item, err := h.service.CreateKMSKey(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), input.Name)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, item)
}

func (h *Handler) rotateKMSKey(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.RotateKMSKey(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) setKMSKeyStatus(w http.ResponseWriter, r *http.Request) {
	var input setKMSKeyStatusRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	item, err := h.service.SetKMSKeyStatus(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key"), input.Status)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) destroyKMSKey(w http.ResponseWriter, r *http.Request) {
	if err := h.service.DestroyKMSKey(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key")); err != nil {
		writeServiceError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) encryptKMS(w http.ResponseWriter, r *http.Request) {
	var input encryptKMSRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	defer clear(input.Plaintext)
	envelope, err := h.service.EncryptKMS(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key"), input.Plaintext, input.Context)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, envelope)
}

func (h *Handler) decryptKMS(w http.ResponseWriter, r *http.Request) {
	var input decryptKMSRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	if input.Envelope.KeyID != chi.URLParam(r, "key") {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	defer clear(input.Envelope.Ciphertext)
	plaintext, err := h.service.DecryptKMS(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), input.Envelope)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	defer clear(plaintext)
	httpx.WriteJSON(w, http.StatusOK, map[string][]byte{"plaintext": plaintext})
}

func (h *Handler) generateKMSDataKey(w http.ResponseWriter, r *http.Request) {
	item, err := h.service.GenerateKMSDataKey(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	defer clear(item.PlaintextKey)
	defer clear(item.EncryptedKey)
	httpx.WriteJSON(w, http.StatusOK, item)
}

func (h *Handler) decryptKMSDataKey(w http.ResponseWriter, r *http.Request) {
	var input decryptKMSDataKeyRequest
	if err := readJSON(w, r, &input); err != nil {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "request body is invalid")
		return
	}
	defer clear(input.EncryptedKey)
	plaintext, err := h.service.DecryptKMSDataKey(r.Context(), principal(r), chi.URLParam(r, "organization"),
		chi.URLParam(r, "project"), chi.URLParam(r, "key"), input.KeyVersion, input.DataKeyID, input.EncryptedKey)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	defer clear(plaintext)
	httpx.WriteJSON(w, http.StatusOK, map[string][]byte{"plaintext_key": plaintext})
}

func (h *Handler) listKeyMetadata(w http.ResponseWriter, r *http.Request) {
	items, err := h.service.ListKeyMetadata(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) startProjectKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.StartProjectKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, job)
}

func (h *Handler) getProjectKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.GetProjectKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "project"), chi.URLParam(r, "job"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, job)
}

func (h *Handler) startOrganizationKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.StartOrganizationKeyRotation(r.Context(), principal(r), chi.URLParam(r, "organization"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, job)
}

func (h *Handler) getOrganizationKeyRotation(w http.ResponseWriter, r *http.Request) {
	job, err := h.service.GetOrganizationKeyRotation(r.Context(), principal(r),
		chi.URLParam(r, "organization"), chi.URLParam(r, "job"))
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, job)
}

func (h *Handler) listAuditEvents(w http.ResponseWriter, r *http.Request) {
	beforeValue := r.URL.Query().Get("before")
	before, err := strconv.ParseInt(beforeValue, 10, 64)
	if beforeValue == "" {
		before = 0
		err = nil
	}
	if err != nil || (beforeValue != "" && before < 1) {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "audit cursor is invalid")
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if r.URL.Query().Get("limit") == "" {
		limit = 50
		err = nil
	}
	if err != nil || limit < 1 || limit > 100 {
		httpx.WriteError(w, r, http.StatusBadRequest, "invalid_request", "audit page size is invalid")
		return
	}
	items, next, err := h.service.ListAuditEvents(r.Context(), principal(r), chi.URLParam(r, "organization"), before, limit)
	if err != nil {
		writeServiceError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, map[string]any{"items": items, "next_before": next})
}
