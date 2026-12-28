# Vercel demonstration mode

The FastAPI Vercel entrypoint remains ulpf.api:app. When VERCEL is present, the runtime policy defaults to a deployment-scoped directory under the system temporary directory. Both SQLite and copied built-in parser files are writable there. Explicit ULPF_DB_PATH and ULPF_PLUGIN_DIR overrides still take precedence; set them only to appropriate writable paths.

ULPF_OPERATOR_PASSWORD must be configured for hosted use. ULPF_OPERATOR_USERNAME defaults to operator. Retain the existing Basic authentication and HTTPS. Never put credentials into source or logs. The unauthenticated health endpoint exposes only runtime status and limits.

Temporary data may disappear between requests, instances, cold starts, or redeployments. The dashboard labels this limitation. In the current tab, the last saved draft can be reviewed from memory even if the server no longer has that draft. The hosted register-and-verify endpoint revalidates the complete draft and fixtures on the server and explicitly registers and processes the sample in one request. It does not guarantee persistence or selection on later requests. No arbitrary Python content is accepted by this endpoint.

Use synthetic logs only. The hosted environment is not an archival storage or multi-tenant product. The offline application is the permanent workflow.

Preview deployment and verification are required before production promotion. Current project uses Shaurya926/ULPF-Final-Prototype, while the primary development repo is Vishwajeet805/ULPF-Universal-Log-Preprocessing-Framework. Change that connection only after explicit owner approval.
