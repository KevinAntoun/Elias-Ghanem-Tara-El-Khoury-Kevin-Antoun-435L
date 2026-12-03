# Sprint II Service 4 — Threat Intelligence

Kevin Antoun owns Service 4 and selected database indexing as its professional enhancement. The existing API stores and searches threat indicators.

## Build and test

With the repository virtual environment active, run these commands from `services/threats`.

```sh
make install
make build
make test
make coverage
make package
```

`install` adds runtime and verification dependencies. `build` invokes PyBuilder to compile-check the service and its shared modules. `test` invokes PyBuilder to run the isolated Threat Intelligence suite. `coverage` measures the Flask entry point and routes. `package` builds the Docker image.

PyBuilder 0.13.25 completed the build and test tasks on Windows and in a Python 3.11 Linux container. The Service 4 suite passed 76 tests with zero failures or skips and covered 188 of 190 statements (99%). Representative cases cover IPv6 normalization, the 63-character DNS label boundary, duplicate inserts, role permissions and rollback after a failed write. The storage-lock test verifies both the failure response and a successful retry.

## Docker deployment

Set `JWT_SECRET` in the root `.env` and run these commands from the repository root. If you export `JWT_SECRET` in your shell, you can omit `--env-file .env`. Compose uses the same secret for Users and Threat Intelligence. The containers run on the Compose network and share a named SQLite volume at `/data`. Threat Intelligence initializes the schema before starting Flask. Users supplies the login endpoint. The Compose stack is designed for a local demonstration.

```sh
docker compose --env-file .env -f services/threats/compose.yaml up --build -d --wait
docker compose --env-file .env -f services/threats/compose.yaml ps
docker compose --env-file .env -f services/threats/compose.yaml logs --tail 30 threats
docker compose --env-file .env -f services/threats/compose.yaml exec threats python -m scripts.bootstrap_admin
```

The default host ports are `5004` for Threat Intelligence and `5001` for Users. Set `THREATS_HOST_PORT` and `USERS_HOST_PORT` to use alternatives. A smoke run used `15004` and `15001`, reached Threat Intelligence from Users over the Compose network, and retrieved a saved indicator after stopping and starting the Threat Intelligence container.

```sh
docker compose --env-file .env -f services/threats/compose.yaml stop threats
docker compose --env-file .env -f services/threats/compose.yaml start threats
```

## HTTP error cases

Import [the Postman collection](../../postman/threats-sprint2.postman_collection.json). Obtain `adminToken` and `employeeToken` from `POST /users/login` and update `baseUrl` if you used a different host port. Create the employee account with `POST /users/register`. The collection asserts the HTTP status and the `{status, message}` error body for each case.

| HTTP | Request condition |
| --- | --- |
| 400 | An administrator submits an invalid severity. |
| 401 | A protected request has no bearer token. |
| 403 | An employee requests the threat list. |
| 404 | An authorized request selects an absent threat ID. |
| 500 | A write encounters an unexpected database error. The client receives a generic error message and the server logs diagnostics. |
| 503 | A competing SQLite write transaction holds the lock beyond the busy timeout. Releasing the lock lets the client retry. |

Use a disposable database for controlled storage failures. For `500`, create the following temporary demonstration trigger, send the request and then drop the trigger. The failed insert rolls back.

```sql
CREATE TRIGGER sprint2_test_failure AFTER INSERT ON threats
BEGIN
    SELECT RAISE(FAIL, 'internal diagnostic');
END;
```

```sql
DROP TRIGGER sprint2_test_failure;
```

For `503`, open a second SQLite connection to the same database. Execute `BEGIN IMMEDIATE`, keep the connection open while sending the Postman request, then roll back the transaction and retry. The retry returned `201` in the Docker smoke run. Newman passed the Postman assertions for all six error responses.

## Profiling and database indexing

Run these commands from the repository root. The workload seeds a private in-memory SQLite database with 100,000 synthetic indicators and sends authenticated requests through the Flask test client. `--without-search-indexes` removes the two sprint indexes from that private database to reproduce the baseline. Both modes use the same data and refresh SQLite planner statistics.

```sh
python -m services.threats.profile_threats --without-search-indexes
python -m services.threats.profile_threats
python -m services.threats.profile_threats --profile cpu
python -m services.threats.profile_threats --profile line
python -m services.threats.profile_threats --profile memory
```

Add `--without-search-indexes` to each profiling command for its baseline. The timings below are medians of 30 requests per query on Windows with Python 3.13 and SQLite 3.50.4.

| Filters | Matches | Baseline | With indexes | Query plan change |
| --- | ---: | ---: | ---: | --- |
| Severity | 399 | 4.080 ms | 1.147 ms | The severity index replaces the table scan. |
| Type and severity | 199 | 7.777 ms | 0.681 ms | The composite index uses both predicates and avoids the temporary sort. |
| Severity and source substring | 133 | 3.454 ms | 0.691 ms | The severity index narrows the rows that SQLite evaluates for the substring. |

`cProfile` measured 0.512 s before indexing and 0.123 s after for the profiled workload. The database query and row-fetch line in `search_threats` fell from roughly 0.540 s to 0.032 s across 93 calls under `line_profiler`. Peak Python allocations measured by `tracemalloc` were 650.2 KiB and 650.0 KiB, respectively. That tool measures Python allocations outside the native SQLite page cache. The workload uses selective filters and an in-memory database, so latency will vary with real data distributions and disk activity. The indexes add storage and write-maintenance cost.

To install the indexes on an existing local database, rerun `python -m database.init_db` with the same database configuration. Compose applies them during startup.
