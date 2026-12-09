# Safe Java document-preview artifact

The committed `pom.xml` is the **inert vulnerable baseline**: one Log4j version property at2.14.1, suitable for Renovate lookup and filesystem/SBOM vulnerability evidence. `baseline-sbom.cdx.json` is explicitly fixture-only. Do not build or run a vulnerable runtime. No exploit or vulnerable code path is needed.

`DocumentPreview.java` uses only JDK17 APIs, including `HttpServer` and `HttpClient`. It never imports or initializes Log4j. It serves only bounded files from the configured synthetic-document directory and introspects every authenticated request with Keycloak. This allows a real session revocation to be observed instead of assuming an old JWT stopped working. The public health route identifies the Java runtime and synthetic data.

## Patch/build/scan workflow

1. Point the trusted dependency manifest at `app/pom.xml`, package `org.apache.logging.log4j:log4j-core`, current version2.14.1, managerMaven, compatible range`<3`. Run the actual Renovate lookup and create a draft patch PR changing the property once. Both API/core dependencies use it.
2. Build only the patched checkout:

   ```sh
   docker build --pull=false --file app/Dockerfile --tag lakewatch-document-preview:patched app
   ```

   The multi-stage build executes `BuildGuard.java` **before Maven resolves dependencies**. It refuses the committed baseline and versions below the configured2.x floor. The floor is a conservative build gate, not a claim of complete advisory coverage; Renovate resolution, compatibility checks and the current Trivy DB decide whether a change is acceptable.
3. The Dockerfile pins Maven3.9.9/Temurin17 builder and Temurin17 runtime by official multiarch registry digest. Maven compiler/jar/dependency plugin versions are pinned. The patched runtime contains the actual dependency JARs under`/app/lib`, making the rebuilt artifact scan meaningful, while its application classpath runs only the JDK-only service JAR. Dependency version is controlled by the reviewed POM, not an override build argument.
4. Scan the actual built image with Trivy and save JSON/SBOM output. Require the old Log4j package version to be absent, the expected new version to be present, and the relevant baseline vulnerability finding to be resolved. Report unrelated runtime-image findings honestly. A dependency string change alone is insufficient.
5. For local K3s rehearsal, save/import the tested image into containerd, retain its immutable image digest and bind that digest to the checked change. Coordinator/infra owns actual import, Argo manifest change and rollout. `deploy_verify_change` must observe the real image digest/revision/health before the Java replacement is claimed deployed.

## Runtime configuration

- `KEYCLOAK_URL`, `KEYCLOAK_REALM`.
- `DOCUMENT_CLIENT_ID`, `DOCUMENT_CLIENT_SECRET` for the confidential introspection client. Supply the secret from the existing private runtime secret, never Git.
- `APP_PORT` defaults8080; `APP_BIND` defaults0.0.0.0.
- `DOCUMENT_ROOT` defaults`/data/documents`; image contains a fictional invoice. Mount the seeded lab document directory when restore/hash demonstrations need the same data.

The runtime is non-root UID10001. Give mounted synthetic files read permission for that UID. Expose the application only inside the lab cluster. `/documents` requires a bearer token and a currently active introspection result; identity backend errors fail closed. `/healthz` requires no credentials. There is no command-execution, upload or logging-expression endpoint.

Tests compile with`javac --release17` and run the benign JDK-only application against a labeled local identity stub. They verify that the same token is denied after introspection changes while a clean control token works. Those tests do not resolve or load the vulnerable baseline dependency. Actual Keycloak integration, image build, scan and Argo deployment remain separate live acceptance receipts.
