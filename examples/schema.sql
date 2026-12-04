CREATE TABLE sessions (
  id UUID PRIMARY KEY,
  session_id VARCHAR(36) NOT NULL,
  refresh_token VARCHAR(255) NOT NULL,
  access_token CHARACTER VARYING(512),
  signature varchar(128),
  public_key VARCHAR(1024),
  cert VARCHAR(2048),
  session_token VARCHAR(8000),
  legacy_jwt VARCHAR(8192),
  user_agent VARCHAR(255),
  notes TEXT,
  pqc_token TEXT
);

-- refresh_token VARCHAR(8) should stay commented out and must not be reported.
