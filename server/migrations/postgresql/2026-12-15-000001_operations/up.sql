-- Counters of the login-style rate limiter, shared by every server instance.
CREATE TABLE rate_limits (
    key           TEXT      NOT NULL PRIMARY KEY,
    window_start  TIMESTAMP NOT NULL,
    hits          INTEGER   NOT NULL
);
CREATE INDEX idx_rate_limits_window ON rate_limits (window_start);

-- Lease that lets exactly one instance run each periodic maintenance job.
CREATE TABLE job_locks (
    name         TEXT      NOT NULL PRIMARY KEY,
    locked_until TIMESTAMP NOT NULL
);
