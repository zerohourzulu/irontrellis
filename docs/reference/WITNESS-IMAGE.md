# Run the IronTrellis witness with Docker

An old backup can carry valid signatures and still leave out a recent change. A witness remembers the latest signed head of a history so that a client can spot a rollback. For that check to help, put the witness on a machine administered separately from the one holding the history.

This guide starts a single witness on the Docker host’s loopback interface. It uses the **1.0.0-rc.3.1 witness server**, separate from the proof rebuild files on the release page.

## Verify and pull the image

Use Docker and Cosign. The digest below pins the image index. The `next` tag moves with prereleases, so do not use it as a pin. The [release workflow](https://github.com/zerohourzulu/irontrellis/actions/runs/49619604195) built Linux images for amd64 and arm64. Only the amd64 image was smoke-tested. The commands below use Linux amd64.

```sh
image='ghcr.io/zerohourzulu/irontrellis-witness@sha256:129867badeb9067c6d3a7e7cb8131482567145a154a68ad539b2e7ad3ab1cff6'
cosign verify "$image" \
  --certificate-identity 'https://github.com/zerohourzulu/irontrellis/.github/workflows/docker-witness.yml@refs/tags/v1.0.0-rc.3.1' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com'
```

Stop if verification fails. After it succeeds, use the same shell to pull the image.

```sh
docker pull --platform linux/amd64 "$image"
```

## Start a new witness

Choose a permanent witness name in place of `witness.example.com`. Use a fresh volume for a new witness. If you already have a witness, preserve its original data and key. Starting with an empty volume creates a different identity.

```sh
docker volume create irontrellis-witness-data
docker run -d --name irontrellis-witness --hostname irontrellis-witness --platform linux/amd64 \
  -e IRONTRELLIS_WITNESS_NAME=witness.example.com \
  -v irontrellis-witness-data:/data \
  -p 127.0.0.1:8411:8411 "$image"
```

The first start initializes `/data`. Keep that volume across restarts and upgrades. Run only one server against it. If a start is refused because "another witness server holds the lock", see [A lock left after a hard stop](witness-service.md#a-lock-left-after-a-hard-stop). The image runs as UID 10001. Protect the volume and its backups because they contain the signing key.

Once the service starts, check its health and read its public verifier key.

```sh
curl --fail --silent --show-error http://127.0.0.1:8411/healthz
docker exec irontrellis-witness irontrellis-witness verifier-key --data /data
```

Expect HTTP 200 with a JSON status of `ok`. If the service does not become healthy, check `docker logs irontrellis-witness` before continuing. Give clients the public verifier key through a trusted channel and have them pin it.

## Register histories and keep the service running

The default setup refuses new registrations until you create an admin token. Run the first command in a private terminal and store the token securely. It appears once. The second command tells the server to reload the token hashes.

```sh
docker exec irontrellis-witness irontrellis-witness token create --data /data
docker kill --signal HUP irontrellis-witness
```

Keep the registration token private. Put a TLS reverse proxy in front of the loopback listener before connecting remote clients. Follow [Connect a history and choose policy](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3.1/docs/WITNESS.md#5-connect-a-history-and-choose-policy) to bind a history. See the [service reference](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3.1/docs/reference/witness-service.md) for proxy settings and [maintenance instructions](https://github.com/zerohourzulu/irontrellis/blob/v1.0.0-rc.3.1/docs/WITNESS.md#4-run-and-maintain-the-service) for backups.

**Known issue for clients from 1.0.0-rc.2 through 1.0.0-rc.3.1.** When two writers update the same history, the client can lose updates to the state it keeps for the remote witness. In 1.0.0-rc.3 and 1.0.0-rc.3.1, a writer can then miss a refusal that should stop a write. Running the server in Docker does not fix this client issue. Use one writer at a time per history, including hooks and background jobs. If you suspect a lost update, pause writes and follow the [release guidance](https://github.com/zerohourzulu/irontrellis/releases/tag/v1.0.0-rc.3.1).

Last reviewed 15 December 2026 for IronTrellis 1.0.0-rc.3.1.
