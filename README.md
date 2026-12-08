# Assessment Manager: Android application vulnerability assessment platform

An academic and defensive platform for assessing **authorized** Android APKs and intentionally vulnerable lab
apps. It inspects APKs read-only, imports evidence a tester collected by hand, turns evidence into **candidate**
findings through versioned rules, and supports the full manual workflow: verification, risk rating,
OWASP MASVS/MASTG mapping, remediation, re-testing and a PDF report.

It runs in two modes that share **the same** analysis engine, rule engine, findings lifecycle and report generator:

| Mode | Stack | Use |
|---|---|---|
| `local` (default) | FastAPI → SQLite + local filesystem | single user on one machine, no sign-in, localhost only |
| `cloud` | Firebase Hosting → Firebase Authentication → Cloud Run (FastAPI) → Firestore + private Cloud Storage | several assessors, each sees only their own projects |

---

## A. Project purpose

Help a tester run a structured, evidence-driven assessment of an Android app they are authorised to test:
collect static and manually gathered dynamic evidence, review rule-generated candidates, confirm or reject them,
rate them High/Medium/Low, map them to OWASP MASVS/MASTG, track remediation and re-tests, and produce a report.
It does not claim to detect every Android vulnerability: it reports what its rules can support with evidence,
and a human decides what is real.

## B. Security boundary

* Uploaded APKs are **untrusted input** and are **never executed, installed, launched or modified**, locally or
  on Cloud Run. Static analysis only reads the ZIP, binary XML and DEX structures in memory.
* The server never connects to devices or emulators, never drives ADB, Frida or Burp Suite, and never performs
  attacks. Dynamic testing is manual; its results are imported as **inert, sanitised JSON**. Commands inside the
  JSON are stored as text and never run.
* APK contents are never sent to third-party services. In cloud mode the only external services are your own
  Firebase/Google Cloud project (Auth, Firestore, Cloud Storage).
* Rules create **Candidate** findings only. Nothing is verified automatically.

## C. Local architecture

```
Browser ──► FastAPI (uvicorn, 127.0.0.1)
              ├── SQLite              ./data/assessments.db
              ├── Local filesystem    ./data/uploads/project_<id>/  ./data/reports/project_<id>/
              └── Analysis engine     (app/services, app/rules, app/analysis)
```

No authentication: local mode is a single-user tool. Do not expose it on a network.

## D. Cloud architecture

```
Browser
   │  https://<project>.web.app
   ▼
Firebase Hosting ── serves /static/* from its CDN; rewrites every other path to Cloud Run
   ▼
Cloud Run: same FastAPI app (ASSESS_MODE=cloud)
   ├── Firebase Authentication: session cookie verified on the server for every request
   ├── Firestore                users/{owner}/projects/{id}/... (records, findings, history, report metadata)
   ├── private Cloud Storage    users/{owner}/projects/{id}/uploads|evidence|reports/...
   └── analysis engine          (unchanged; reads a temporary local copy of the APK)
```

How it fits together:

* **Storage abstraction** (`app/backends.py`): `ASSESS_MODE` selects either the SQLite repositories plus
  local file storage, or the Firestore repositories plus Cloud Storage. Both sets have identical interfaces, so
  routers, the rule engine, the findings lifecycle and reporting have no cloud-specific code paths.
* **APK analysis on Cloud Run**: private object → private temp dir (`/tmp`, 0700) → SHA-256 re-checked against the
  hash recorded at upload → read-only analysis → evidence and findings to Firestore → temp dir removed (always,
  even on error). The container filesystem is never relied on between requests.
* **Reports**: ReportLab writes the PDF to a temp dir → it is uploaded to the private bucket → metadata (SHA-256,
  size, object name) is stored in Firestore → the temp copy is removed.
* **Large evidence**: a real APK's static code evidence is several MB, above Firestore's 1 MiB document limit, so
  it is stored as a private gzip object with its SHA-256 in the Firestore record.

### Authorization model (cloud)

1. Only users on the allow-list (`ASSESS_ALLOWED_EMAILS` / `ASSESS_ALLOWED_EMAIL_DOMAINS`) with a verified e-mail
   address and an enabled sign-in provider can obtain a session. The allow-list is required: the app refuses to
   start without one.
2. Every request (except `/auth/login`, `/auth/session`, `/health`, `/static/*`) must carry a valid Firebase
   **session cookie**, verified by the server with the Admin SDK, including revocation. Hiding UI elements is not
   the control: unauthenticated API requests get `401`.
3. **Ownership.** A new project's `owner_id` is the verified Firebase uid of the caller. It is never read from a
   form, header or query string. All Firestore data lives under `users/{owner_id}/projects/{id}` and all objects
   under `users/{owner_id}/projects/{id}/`, so every query is scoped to the signed-in owner. Files, inspections,
   evidence, findings, history, re-tests and reports are children of the project and inherit its ownership.
4. As defence in depth, every project route also checks `project.owner_id` against the caller. Another user's
   project, file, finding, evidence or report answers **404** (indistinguishable from "does not exist"), and so
   do downloads. Signed URLs, if enabled, are minted only after that check.
5. State-changing requests need a **CSRF token** bound to the session, and an allowed `Origin`.
6. The browser never talks to Firestore or Cloud Storage: `firestore.rules` and `storage.rules` deny all client
   access. The server uses its service account (IAM, least privilege; see N).

Local mode keeps its single-user behaviour: every project belongs to the local owner and no sign-in exists.

## E. Prerequisites

* Python 3.10+ (tested on 3.12).
* Cloud mode only: a Google Cloud project with billing (the Firebase Blaze plan), the
  [gcloud CLI](https://cloud.google.com/sdk/docs/install), and the Firebase CLI (`npm install -g firebase-tools`).
  Docker is optional (`gcloud run deploy --source .` builds the image with Cloud Build).

## F. Local setup

```bash
cd assessment-manager
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open http://127.0.0.1:8000. Local mode needs no Google libraries and no configuration.

* All data lives in `./data` (override with `ASSESS_DATA_DIR`). Uploads are stored with mode 0600, never executable.
* Maximum upload size: `ASSESS_MAX_UPLOAD_MB` (default 100).
* Back up by copying `data/` while the server is stopped. Databases from earlier versions are migrated
  automatically (an `owner_id` column set to `local` is added).
* Schema migrations are numbered, additive-only steps recorded in the `schema_migrations` table
  (`app/database.py`, `MIGRATIONS`). Only `CREATE TABLE/INDEX IF NOT EXISTS` and `ALTER TABLE ... ADD COLUMN`
  are accepted; anything else is refused before the database is opened for writing.
* Before an existing database is upgraded, a copy is written with SQLite's online backup API to
  `data/db-backups/assessments-<UTC time>-pre-v<N>.db` and verified (`PRAGMA integrity_check` and identical row
  counts). If verification fails, nothing is migrated. Row counts are checked again after migrating. Backups are
  never deleted automatically; remove old ones yourself once you are satisfied.
* To test an existing database without changing it:
  `python scripts/check_db_compat.py --db data/assessments.db`. The original is opened read-only and copied to
  a temporary directory; the copy is migrated, every pre-existing row is compared, and each project's pages are
  rendered. Only counts are printed.

| Package | Purpose |
|---|---|
| fastapi, starlette, pydantic | Web framework, routing, validation of imported evidence |
| uvicorn[standard] | ASGI server (local and Cloud Run) |
| Jinja2 | Server-rendered HTML UI |
| python-multipart | File uploads |
| reportlab | PDF reports |
| pytest, httpx, pypdf | Tests |
| google-cloud-firestore, google-cloud-storage, firebase-admin | Cloud mode only (`requirements-cloud.txt`) |

## G. Cloud setup (overview)

1. Create or choose the Firebase / Google Cloud project (H).
2. Enable Authentication and create assessor accounts (I).
3. Create Firestore (J) and a private bucket (K).
4. Create the runtime service account and grant least-privilege roles (N).
5. Store the session secret in Secret Manager, then deploy to Cloud Run (L, M).
6. Deploy Firebase Hosting with the Cloud Run rewrite (P).
7. Open `https://YOUR_PROJECT_ID.web.app` and run the deployment checks in Q.

Set these shell variables first; every command below uses them:

```bash
export PROJECT_ID=your-project-id
export REGION=asia-south1                       # must be a region Hosting can rewrite to; also in firebase.json
export BUCKET=${PROJECT_ID}-assessments-private
export SA=assessment-run@${PROJECT_ID}.iam.gserviceaccount.com
gcloud config set project $PROJECT_ID
gcloud services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
  firestore.googleapis.com storage.googleapis.com secretmanager.googleapis.com \
  identitytoolkit.googleapis.com firebasehosting.googleapis.com
```

## H. Firebase project setup

1. https://console.firebase.google.com → **Add project** → pick your existing Google Cloud project (or create one).
2. Upgrade to the **Blaze** plan (needed for Cloud Run rewrites).
3. **Project settings → General → Your apps → Add app → Web**. Do not enable Firebase Hosting setup here.
   Copy `apiKey` and `authDomain`. They are the **public** web configuration. They identify the project, are
   visible to every browser, and are **not secrets**. They go into `ASSESS_FIREBASE_API_KEY` /
   `ASSESS_FIREBASE_AUTH_DOMAIN`.
4. Optional hardening: in Google Cloud console → APIs & Services → Credentials, restrict that browser key to HTTP
   referrers `https://YOUR_PROJECT_ID.web.app/*` and `https://YOUR_PROJECT_ID.firebaseapp.com/*`.
5. `cp .firebaserc.example .firebaserc` and set your project id (`.firebaserc` is git-ignored).

## I. Firebase Authentication setup

1. Console → **Authentication → Get started → Sign-in method**.
2. Enable **Email/Password** (leave "Email link" off). Optionally enable **Google** and set
   `ASSESS_AUTH_PROVIDERS=password,google`.
3. **Authentication → Settings → User actions**: turn off **Enable create (sign-up)** so nobody can self-register.
   (The server also requires a verified e-mail and the allow-list, so a self-registered account is refused anyway.)
4. **Authentication → Settings → Authorized domains**: `YOUR_PROJECT_ID.web.app` and `YOUR_PROJECT_ID.firebaseapp.com`
   are there by default; add any custom domain.
5. Create each assessor with a verified address (the console's "Add user" does not mark addresses verified):

```bash
pip install -r requirements-cloud.txt
gcloud auth application-default login           # your own admin credentials, not the service's
python scripts/create_user.py --project $PROJECT_ID --email alice@example.org
```

Then add the address to `ASSESS_ALLOWED_EMAILS`.

## J. Firestore setup

```bash
gcloud firestore databases create --location=$REGION --type=firestore-native
firebase deploy --only firestore:rules,firestore:indexes      # deny-all client rules; no composite indexes needed
```

All queries are single-collection reads within the owner's path, so no composite indexes are required.

## K. Cloud Storage setup

A dedicated, private bucket (not the public-facing Firebase Storage bucket):

```bash
gcloud storage buckets create gs://$BUCKET --location=$REGION \
  --uniform-bucket-level-access --public-access-prevention
gcloud storage buckets describe gs://$BUCKET --format="value(iamConfiguration.publicAccessPrevention)"   # enforced
```

Never grant `allUsers` or `allAuthenticatedUsers` on this bucket. Only the runtime service account gets access
(N). Optionally deploy `storage.rules` (deny-all) to the default Firebase Storage bucket with
`firebase deploy --only storage`, so the client SDK cannot use it either.

## L. Cloud Run setup

```bash
# Service account the app runs as (no key file is ever created)
gcloud iam service-accounts create assessment-run --display-name="Assessment Manager (Cloud Run)"

# Session/CSRF signing secret in Secret Manager (never in the repository or env files)
openssl rand -hex 32 | tr -d '\n' | gcloud secrets create assess-session-secret --data-file=-
gcloud secrets add-iam-policy-binding assess-session-secret --member=serviceAccount:$SA \
  --role=roles/secretmanager.secretAccessor

# Non-secret configuration
cp deploy/env.example.yaml deploy/env.yaml      # git-ignored; fill in PROJECT_ID, BUCKET, web config, allow-list

# Build (Cloud Build, using the Dockerfile) and deploy
gcloud run deploy assessment-manager --source . --region $REGION \
  --service-account $SA \
  --allow-unauthenticated \
  --env-vars-file deploy/env.yaml \
  --set-secrets ASSESS_SESSION_SECRET=assess-session-secret:latest \
  --cpu 2 --memory 2Gi --concurrency 20 --timeout 120 --max-instances 3 \
  --execution-environment gen2
```

`--allow-unauthenticated` is required because Firebase Hosting rewrites do not send Google identity tokens. It
lets requests *reach* the container. The application itself refuses every unauthenticated request except the
sign-in page, `/health` and static assets. `/tmp` on Cloud Run is in-memory, so `--memory 2Gi` covers a 30 MB APK,
its temporary copy and the analysis.

## M. Required environment variables

**Public / non-secret** (Cloud Run env vars, `deploy/env.yaml`):

| Variable | Required | Meaning |
|---|---|---|
| `ASSESS_MODE` | yes | `cloud` (the image sets it); `local` is the default elsewhere |
| `GOOGLE_CLOUD_PROJECT` | yes | project id |
| `ASSESS_STORAGE_BUCKET` | yes | private bucket name |
| `ASSESS_FIREBASE_API_KEY` | yes | public Firebase web API key |
| `ASSESS_FIREBASE_AUTH_DOMAIN` | yes | `YOUR_PROJECT_ID.firebaseapp.com` |
| `ASSESS_ALLOWED_EMAILS` / `ASSESS_ALLOWED_EMAIL_DOMAINS` | at least one | who may sign in |
| `ASSESS_AUTH_PROVIDERS` | no | `password` (default) and/or `google` |
| `ASSESS_REQUIRE_EMAIL_VERIFIED` | no | default `true` |
| `ASSESS_SESSION_HOURS` | no | session length, default 8 (1 to 336) |
| `ASSESS_MAX_UPLOAD_MB` | no | default and maximum 30 in cloud mode (Cloud Run's request limit is 32 MiB) |
| `ASSESS_FIRESTORE_DATABASE` | no | default `(default)` |
| `ASSESS_FIRESTORE_PREFIX` | no | collection prefix to separate environments in one database |
| `ASSESS_ALLOWED_ORIGINS` | no | defaults to `https://PROJECT.web.app,https://PROJECT.firebaseapp.com` |
| `ASSESS_SIGNED_URL_DOWNLOADS` | no | `true` redirects downloads to 5-minute V4 signed URLs (needs the extra IAM role in N) |
| `ASSESS_TMP_DIR` | no | scratch directory, `/tmp` in the image |
| `PORT`, `WEB_CONCURRENCY` | no | set by Cloud Run / the image (2 uvicorn workers) |

**Private** (Secret Manager only):

| Variable | Meaning |
|---|---|
| `ASSESS_SESSION_SECRET` | 32+ random characters; signs CSRF tokens. Mounted with `--set-secrets`. |

There is **no service-account key**: Firestore, Cloud Storage and the Firebase Admin SDK authenticate as the
Cloud Run service account through Application Default Credentials.

Local mode variables: `ASSESS_DATA_DIR`, `ASSESS_MAX_UPLOAD_MB`.

## N. IAM permissions (least privilege)

Runtime service account `assessment-run@PROJECT.iam.gserviceaccount.com`:

| Role | Scope | Why |
|---|---|---|
| `roles/datastore.user` | project | read/write Firestore documents |
| `roles/storage.objectUser` | **the bucket only** | create/read/delete objects; cannot change bucket IAM or make objects public |
| custom role `assessmentAuthSessions` with `firebaseauth.users.get`, `firebaseauth.users.createSession`, `firebaseauth.users.update` | project | verify revocation, create session cookies, revoke sessions at sign-out |
| `roles/secretmanager.secretAccessor` | the `assess-session-secret` secret only | read the session secret |
| `roles/iam.serviceAccountTokenCreator` | **on itself**, only if `ASSESS_SIGNED_URL_DOWNLOADS=true` | sign V4 URLs without a key file |

```bash
gcloud projects add-iam-policy-binding $PROJECT_ID --member=serviceAccount:$SA --role=roles/datastore.user
gcloud storage buckets add-iam-policy-binding gs://$BUCKET --member=serviceAccount:$SA --role=roles/storage.objectUser
gcloud iam roles create assessmentAuthSessions --project=$PROJECT_ID --title="Assessment Manager sessions" \
  --permissions=firebaseauth.users.get,firebaseauth.users.createSession,firebaseauth.users.update --stage=GA
gcloud projects add-iam-policy-binding $PROJECT_ID --member=serviceAccount:$SA \
  --role=projects/$PROJECT_ID/roles/assessmentAuthSessions
# only with signed-URL downloads:
# gcloud iam service-accounts add-iam-policy-binding $SA --member=serviceAccount:$SA --role=roles/iam.serviceAccountTokenCreator
```

If session creation fails with a permission error naming `serviceusage.services.use`, also grant
`roles/serviceusage.serviceUsageConsumer`. Do **not** give the runtime account Owner, Editor, Firebase Admin or
Storage Admin. The person deploying needs Cloud Run Admin, Service Account User on `$SA`, Cloud Build Editor,
Artifact Registry Writer and Firebase Hosting Admin. Those are deployer roles, not runtime roles.

## O. Docker build and run

The image (see `Dockerfile`) contains only `app/` and the runtime dependencies from `requirements-cloud.txt`. It
runs as a non-root user, and `.dockerignore` is an allow-list, so `data/`, tests, fixtures, `.env` files, keys and
reports never enter it.

```bash
docker build -t assessment-manager .
# Cloud mode needs Google credentials; for a local trial mount an ADC file read-only:
docker run --rm -p 8080:8080 --env-file deploy/local-cloud.env \
  -e GOOGLE_APPLICATION_CREDENTIALS=/adc.json \
  -v $HOME/.config/gcloud/application_default_credentials.json:/adc.json:ro assessment-manager
```

(`deploy/local-cloud.env` is your own git-ignored file with the variables from M, including a session secret.)

`gcloud run deploy --source .` (L) builds the same Dockerfile in Cloud Build, so local Docker is optional.

## P. Firebase Hosting deployment

`firebase.json` serves `hosting/public/static/*` from the CDN and rewrites every other path to the Cloud Run
service `assessment-manager` in `asia-south1`. Change `region` there if you deploy elsewhere. The predeploy hook
copies `app/static` into `hosting/public/static`.

```bash
firebase use $PROJECT_ID
firebase deploy --only hosting
```

Notes: Hosting forwards only the cookie named `__session`, which is why the session cookie has that name.
Hosting enforces a 60-second request timeout. All dynamic responses carry `Cache-Control: private, no-store`,
so the CDN never caches pages.

## Q. Testing

```bash
pip install -r requirements.txt
python -m pytest                                   # 479 tests; emulator tests are skipped unless emulators run
```

| Suite | What it proves |
|---|---|
| original 300 tests | APK inspection, AXML/DEX parsing, manifest/code evidence, all 17 rules, dynamic evidence, rule engine, lifecycle, OWASP mapping, reporting, no-execution guards, local mode unchanged |
| `test_cloud_config.py` | mode selection, fail-closed cloud configuration |
| `test_cloud_auth.py` | unauthenticated denial on every route, sign-in policy, cookie flags, CSRF, Origin checks, logout revocation, headers, size limit, no stack traces |
| `test_cloud_ownership.py` | user A can use A's resources; user B gets 403/404 on A's project, files, downloads, findings, evidence, reports and every POST; nothing of A's changes |
| `test_cloud_storage.py` | private object naming, SHA-256 integrity, tamper detection, scratch cleanup, reports in storage, deletion |
| `test_cloud_workflow.py` | full Binary Eye workflow in cloud mode with process launching forbidden; findings identical to local mode |
| `test_storage_adapters.py` | local adapters, SQLite migration, fail-closed cloud data layer |
| `test_migrations.py` | additive-only migration guard, verified pre-migration backup, three old schemas upgraded with every row preserved, idempotence, migrated assessment opens and reports, compat script leaves the original untouched |
| `test_ui_pages.py`, `test_cloud_ui_pages.py` | redesigned UI: dashboard metrics equal stored data, APK Analysis, dynamic view, Vulnerability Explorer filters, Report Generator, Rules & Checks, whitelisted return targets, no inline scripts, every navigation link resolves, auth/ownership/CSRF on the new pages |
| `test_cloud_guards.py` | no execution primitives in the cloud layer; the cloud workflow launches no process and opens no socket |
| `test_cloud_fakes.py` | the in-memory fakes reproduce the Firestore/Storage semantics the app relies on |
| `test_cloud_emulators.py` | the real Google client adapters against the Firestore emulator, the Firebase Auth emulator and a GCS-compatible emulator, including an end-to-end run |

The fakes (`tests/cloud_fakes.py`) contain no authorisation logic, just like the real services called with the
server's service account. Ownership is enforced above them in the shared code. **Passing tests against fakes
or emulators does not prove a real deployment works.** After deploying, check: sign-in; create a project;
upload an APK and confirm the object under `users/<uid>/projects/<id>/uploads/` in the bucket; run static
analysis and see findings in Firestore; import dynamic evidence and confirm masking; walk a finding through the
lifecycle; generate a PDF and confirm it under `.../reports/`; sign in as a second allow-listed user and confirm
the first user's URLs return 404; confirm `curl https://YOUR_PROJECT_ID.web.app/projects/1/findings.json` returns 401.

Emulator run:

```bash
firebase emulators:exec --only firestore,auth --project demo-assess \
  "STORAGE_EMULATOR_HOST=http://127.0.0.1:4443 python -m pytest tests/test_cloud_emulators.py"
# with a GCS-compatible emulator (e.g. fake-gcs-server) on :4443 holding bucket demo-assess.appspot.com
```

## R. End-to-end workflow

```
APK → Intake → Metadata → Static evidence → Dynamic evidence import → Rule evaluation → Candidate findings
    → Manual verification → Risk assessment → OWASP mapping → Remediation → Re-testing → PDF report
```

The **Assessment overview** page (`/projects/{id}/assessment`) shows the pipeline computed from database
records only: *Uploaded → Information Gathered → Static Complete → Dynamic Pending/Complete → Verification →
Risk Assigned → Report Ready*.

1. **Create a project** and **upload the APK** (Files & notes page). Upload validates the archive and runs two
   read-only inspectors: `apk_metadata` (identity, SDKs, permissions, components, SHA-256) and
   `manifest_security_evidence` (debuggable, backup, cleartext and network security config, exported components,
   permissions). Invalid or corrupted APKs are rejected and nothing is stored.
2. **Run static analysis.** This extracts code evidence (DEX string constants and security-relevant API call sites
   with resolved constant arguments, string resources, text assets) and evaluates every registered rule.
   Uploaded decompiled sources (`.java`, `.kt`, `.smali`, `.xml`, `.json`, `.properties`) are analysed too.
3. **Dynamic testing is manual.** Export your observations as JSON and import them on the **Evidence** page
   (format below). Values in credential, token and account-data positions are masked on import. Then mark
   dynamic testing complete and use *Re-evaluate rules*.
4. **Verify every candidate** on its finding page: review evidence, description and affected component, add notes
   and supporting evidence (text or linked dynamic evidence), then mark it **Verified** or **False Positive**.
5. **Assess risk:** set High, Medium or Low with a rationale (and optionally edit the impact). Rules only
   *suggest* a severity; the tester decides. No CVSS score is calculated.
6. **Remediate:** review the guidance, add remediation notes and mark the finding **Remediated**.
7. **Re-test:** record the date, evidence, result (**Fixed** or **Not Fixed**) and notes. A *Not Fixed* result
   allows another remediation cycle. Original evidence and history are never deleted.
8. **Generate the report** (one click). The PDF contains: cover page, application identity, package name,
   version, SHA-256, scope and authorization statement, executive summary, methodology (eight phases), findings
   summary by High/Medium/Low, detailed findings, evidence, impact, severity, affected component, MASVS mapping,
   MASTG mapping, remediation, re-testing results, conclusion and references. Only findings the tester confirmed
   are detailed; unreviewed candidates and false positives are only counted.

### Finding lifecycle

```
Candidate ──► Verified ──► Remediated ──► Re-tested (Fixed | Not Fixed)
    │                           ▲                      │ Not Fixed
    └──► False Positive         └──────────────────────┘
          (can be re-opened as Candidate)
```

### U. How dynamic evidence works (JSON format)

```json
{
  "schema_version": "1.0",
  "source_tool": "adb logcat (manual)",
  "evidence": [
    {
      "timestamp": "2026-10-08T10:15:00Z",
      "category": "logcat",
      "event_type": "log_line",
      "class": "com.example.LoginActivity",
      "method": "onLogin",
      "component": "com.example.LoginActivity",
      "data": "D/Login: password=hunter2",
      "screenshot": "login-01.png",
      "finding_id": 12,
      "rule_id": "SENSITIVE_DATA_IN_LOGS"
    }
  ]
}
```

Categories: `runtime_permission`, `logcat`, `file_storage`, `sqlite`, `shared_preferences`, `auth_session`,
`webview`, `network_traffic`. Unknown fields, wrong types, unknown categories, path-like screenshot references,
documents over 2 MB and references to findings or rules that do not exist are rejected. Imports are
all-or-nothing, and nothing in the file is ever executed.

### Rules (catalog 1.0.0)

| Rule | Evidence | MASVS / MASTG |
|---|---|---|
| DEBUGGABLE | manifest | MASVS-RESILIENCE-4 / MASTG-TEST-0226 |
| BACKUP_ENABLED | manifest | MASVS-STORAGE-2 / MASTG-TEST-0262 |
| CLEARTEXT_TRAFFIC | manifest + network security config + http:// URLs in code | MASVS-NETWORK-1 / MASTG-TEST-0235 |
| EXPORTED_COMPONENT | manifest | MASVS-PLATFORM-1 / MASTG-TEST-0364, -0365, -0366, -0355 |
| PERMISSION_REVIEW | manifest | MASVS-PRIVACY-1 / MASTG-TEST-0254 (custom permissions: MASVS-PLATFORM-1 / MASTG-TEST-0024) |
| HARDCODED_SECRET | code, resources, assets | MASVS-STORAGE-1 / no reliable MASTG test (left empty) |
| WEAK_CIPHER_ALGORITHM | code | MASVS-CRYPTO-1 / MASTG-TEST-0221 |
| ECB_MODE | code | MASVS-CRYPTO-1 / MASTG-TEST-0232 |
| WEAK_HASH | code | MASVS-CRYPTO-1 / MASTG-TEST-0014 |
| STATIC_IV | code | MASVS-CRYPTO-1 / MASTG-TEST-0309 |
| HARDCODED_CRYPTO_KEY | code | MASVS-CRYPTO-2 / MASTG-TEST-0212 |
| INSECURE_CRYPTO_CONFIG | code | MASVS-CRYPTO-1 (key size: MASVS-CRYPTO-2 / MASTG-TEST-0208; RSA no padding: MASTG-TEST-0014) |
| WEBVIEW_JAVASCRIPT_INTERFACE | code | MASVS-PLATFORM-2 / MASTG-TEST-0033 |
| WEBVIEW_FILE_ACCESS | code | MASVS-PLATFORM-2 / MASTG-TEST-0252 |
| WEBVIEW_INSECURE_SETTINGS | code | MASVS-PLATFORM-2 / MASTG-TEST-0031 (SSL errors: MASVS-NETWORK-1 / MASTG-TEST-0284; debugging: MASVS-RESILIENCE-4 / MASTG-TEST-0227) |
| SENSITIVE_DATA_IN_LOGS | imported Logcat evidence | MASVS-STORAGE-2 / MASTG-TEST-0203 |
| SENSITIVE_DATA_IN_LOCAL_STORAGE | imported SharedPreferences / SQLite / file evidence | MASVS-STORAGE-1 / MASTG-TEST-0207 (SharedPreferences: MASTG-TEST-0287) |

Rule metadata lives in `app/rules/catalog.json`. MASVS control and MASTG test names live in
`app/rules/owasp_registry.json`, taken from mas.owasp.org on 2026-10-08. The registry refuses to load a mapping
to an unknown ID or to a MASTG test that belongs to a different MASVS control. Some mapped tests (0014, 0024,
0031, 0033) are marked *deprecated* by OWASP in favour of newer tests, and the registry records that.

## V. How reports are generated

`app/services/reporting.py` (ReportLab, unchanged logic) builds the PDF from stored records only. It details
**confirmed** findings (verified, remediated, re-tested), never candidates or false positives, and calculates no CVSS.
Where it is written is decided by the report store: local mode writes `data/reports/project_<id>/…pdf`. Cloud mode
writes to a temporary file, uploads it to `users/<owner>/projects/<id>/reports/…pdf` in the private bucket and
removes the local copy. In both modes the SHA-256, size and number of findings are recorded. Downloads go through
the same ownership check as every other route.

## W. Switching between local and cloud modes

* **Local**: do nothing (`ASSESS_MODE` unset or `local`) and run `uvicorn app.main:app --reload`.
* **Cloud**: `ASSESS_MODE=cloud` plus the variables in M. The Docker image sets `ASSESS_MODE=cloud`. Missing or
  unsafe settings stop startup with a clear error instead of running half-configured.
* Data does not migrate automatically between modes. They are separate stores.

## User interface

Server-rendered Jinja2 pages with one stylesheet (`app/static/style.css`), a self-hosted icon sprite
(`app/static/icons.svg`) and progressive-enhancement JavaScript (`app/static/app.js`). There's no frontend
framework, no external fonts or CDNs, and no inline script, so the Content-Security-Policy stays strict.
Palette: Graphite `#262B2B` sidebar, Warm Stone `#E8E6E1` pages, Soft Off-White `#F7F6F2` surfaces, Muted Teal
`#52766C` primary actions, Muted Amber `#C49A52` Medium/warnings, Muted Red `#A94D4D` High/errors.

| Page | Route |
|---|---|
| Dashboard | `GET /` (real assessment and finding totals, next workflow step per assessment) |
| Vulnerability Explorer | `GET /findings` (all assessments; search plus status, severity, confidence, re-test, rule and assessment filters) |
| Report Generator | `GET /reports` (choose an assessment), `GET /projects/{id}/reports` (readiness, generate, history) |
| Rules & Checks | `GET /rules` (read-only catalog; rules run only from an assessment) |
| Assessment: Overview / APK Analysis / Static Evidence / Dynamic Analysis / Findings / Reports | `/projects/{id}/assessment`, `/projects/{id}`, `/projects/{id}/evidence?view=static`, `/projects/{id}/evidence?view=dynamic`, `/projects/{id}/findings`, `/projects/{id}/reports` |

Long actions (upload, static analysis, report generation) show a busy state; there are no fake progress
bars, because the server reports no progress. After a POST, forms can return to the page they came from via a
whitelisted `return_to` value (`overview`, `apk`, `evidence`, `reports`); anything else falls back to the Overview.

## Project structure

```
app/
  main.py                 app factory; selects backends; auth, CSRF and security middleware in cloud mode
  backends.py             LOCAL vs CLOUD backend selection (the storage/persistence abstraction)
  config.py               settings from environment; fail-closed cloud validation
  principal.py            request principal, owner id, ownership check
  security.py             security headers, no-store caching, request body limit
  database.py             SQLite schema (+ additive migrations)
  repository.py           SQLite: projects, files, inspections, notes, results
  assessment_repository.py SQLite: evidence, rule runs, findings, workflow, reports
  cloud/
    auth.py               Firebase Auth verification, session cookies, CSRF, auth middleware, /auth routes
    firestore_repository.py  Firestore implementations of both repositories
    cloud_storage.py      private Cloud Storage file storage and report store
    document_store.py     minimal Firestore interface + real adapter
    object_store.py       minimal Cloud Storage interface + real adapter
  analysis/  rules/  services/   analysis engine, rule engine, lifecycle, reporting (shared by both modes)
  routers/  templates/  static/  UI (login.html, app.js and login.js added for cloud sign-in and CSRF)
tests/                    479 tests (300 original + 137 cloud/abstraction + 42 UI), fakes in cloud_fakes.py
Dockerfile  .dockerignore  requirements.txt  requirements-cloud.txt
firebase.json  firestore.rules  firestore.indexes.json  storage.rules  .firebaserc.example
deploy/env.example.yaml   scripts/sync_hosting_static.sh   scripts/create_user.py
samples/                  sample Binary Eye report and workflow records
```

## S. Limitations

* **Candidates are not vulnerabilities.** Static signals are hints for a human; nothing is verified automatically.
* **Static analysis is approximate**: linear per-method register tracking; no cross-method data flow, reflection,
  native `.so`, dynamically loaded or packed DEX; split APKs, AAB and XAPK are not supported.
* **Secrets detection is heuristic**; values are masked in findings, UI and reports, but raw extracted strings stay
  in the evidence store (local `data/` or the private bucket) so rules can be re-evaluated.
* **Dynamic evidence masking** covers common credential, token, account and card patterns only; sanitise exports.
* **Network security config**: pinning and debug-overrides are recorded but not evaluated by rules.
* **OWASP mappings** reflect mas.owasp.org as retrieved on 2026-10-08; unreliable MASTG mappings are left empty.
* **Cloud mode**: uploads are capped at 30 MB (Cloud Run's 32 MiB request limit). Requests through Hosting time out
  after 60 seconds (the Binary Eye APK analyses in about 2 seconds). The Cloud Run URL is publicly reachable
  (required by Hosting rewrites), but the app authenticates every request. Sessions are re-verified with
  revocation at most once a minute per instance, so a revoked session can live up to 60 more seconds on a warm
  instance. Projects belong to one owner; there is no sharing between users. Integer ids come from Firestore
  counter documents, which suits a small team, not high write rates.
* The legacy manual *Results* table keeps its original five-level scale; findings use High/Medium/Low only.

## T. Security considerations

* Protect `data/` in local mode; keep local mode on `127.0.0.1`.
* In cloud mode keep the allow-list tight, keep sign-up disabled, rotate `assess-session-secret` by adding a new
  secret version and redeploying (this invalidates outstanding CSRF tokens), and review IAM so only the runtime
  service account can read the bucket.
* Never commit `.env`, `.firebaserc`, `deploy/env.yaml`, service-account keys or data (`.gitignore` covers them).
* Logs contain request paths and error types, never tokens, cookies, passwords or APK contents.
* Use the platform only on applications you are authorised to test.
