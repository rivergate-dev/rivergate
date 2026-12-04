CREATE INDEX dynamic_secret_leases_failed_recent_idx
    ON dynamic_secret_leases (updated_at DESC)
    WHERE status = 'failed';
