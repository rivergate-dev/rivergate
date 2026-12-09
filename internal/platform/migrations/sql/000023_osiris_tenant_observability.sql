CREATE TABLE osiris_request_events (
    event_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    organization_id TEXT NOT NULL REFERENCES organizations(organization_id) ON DELETE CASCADE,
    component TEXT NOT NULL CHECK (component IN ('anubis', 'horus')),
    route_template TEXT NOT NULL CHECK (length(route_template) <= 512),
    status_class TEXT NOT NULL CHECK (status_class IN ('2xx', '3xx')),
    duration_ms DOUBLE PRECISION NOT NULL CHECK (duration_ms >= 0),
    trace_id TEXT NOT NULL DEFAULT '',
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX osiris_request_events_org_time_idx
    ON osiris_request_events (organization_id, occurred_at DESC);
CREATE INDEX osiris_request_events_retention_idx
    ON osiris_request_events (occurred_at);
