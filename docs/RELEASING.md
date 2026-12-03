# Publishing changes and releases

This guide is for maintainers who update the repository with GitHub Desktop
and publish releases in the GitHub web interface. No terminal is needed; the
command-line equivalents are noted where useful.

A release consists of what GitHub Actions builds for you:

| Asset | Purpose |
|---|---|
| `rhenium-vX.Y.Z-linux-amd64.tar.gz`, `…-arm64.tar.gz` | Binary, systemd unit and drop-in, example configuration, AppArmor, firewalld and ufw profiles, scripts, documentation |
| `SHA256SUMS` | Checksums of the archives |
| `SHA256SUMS.sig` | Ed25519 signature of `SHA256SUMS`; `install.sh` and `update.sh` refuse releases without a valid signature |
| `rhenium-vX.Y.Z.spdx.json` | Software bill of materials (SBOM) |

Each archive also has a build provenance attestation (GitHub artifact
attestations), verifiable with
`gh attestation verify rhenium-vX.Y.Z-linux-amd64.tar.gz --repo ArgonHC/rhenium-mail-gateway`.

`install.sh` always installs the newest **published release**. A tag alone is
not enough: if the release workflow fails, no release exists and the installer
stops with "no published release found".

---

## 1. One-time setup: the release signing key

Rhenium uses **the same release signing key as Iridium**: the public key in
`deploy/release-signing-key.pub` (and built into `scripts/install.sh` and
`scripts/update.sh`) is Iridium's. The private key must be available to this
repository's release workflow as a secret:

1. Open your stored copy of `release-signing-key.pem` (the one you added to
   the Iridium repository) with a text editor. It looks like this:

   ```text
   -----BEGIN PRIVATE KEY-----
   MC4CAQAwBQYDK2VwBCIE…
   -----END PRIVATE KEY-----
   ```

2. Select everything, including the BEGIN and END lines, and copy it.
3. On github.com open **ArgonHC/rhenium-mail-gateway** › **Settings** ›
   **Secrets and variables** › **Actions** › **New repository secret**.
4. Name: `RELEASE_SIGNING_KEY`, Secret: paste › **Add secret**.

The release workflow checks that the secret matches
`deploy/release-signing-key.pub` before it builds anything and stops with a
clear message if it does not. Anyone with this key can sign releases that
your servers will install: do not commit it, mail it or leave it in the
Downloads folder.

> **A separate key for Rhenium** (optional): generate a new Ed25519 key pair
> (`openssl genpkey -algorithm ed25519 -out release-signing-key.pem` and
> `openssl pkey -in release-signing-key.pem -pubout`), put the public key into
> `deploy/release-signing-key.pub` and into the `RELEASE_PUBKEY` blocks of
> `scripts/install.sh` and `scripts/update.sh`, store the private key as the
> secret, and publish a new release. Servers installed with the old key need
> one manual update with `update.sh --binary` from a verified archive.

---

## 2. Putting a new version into the repository

You receive a new version as a source archive (for example
`rhenium-mail-gateway-vX.Y.Z-source.tar.gz`).

1. **Extract the archive.** Right-click the file › *Extract* › *Extract archive
   here*. You get a folder `rhenium-mail-gateway`.
2. **Open your repository folder.** In GitHub Desktop: *Repository* › *Show in
   your File Manager*.
3. **Show hidden files in both file manager windows (Ctrl+H).** The folder
   `.github` (CI and release workflows) and the file `.gitignore` start with a
   dot and are hidden otherwise. Without them, GitHub cannot build releases.
4. **Empty the repository folder except `.git`.** Select everything *except*
   the `.git` folder and move it to the trash, so files removed in the new
   version also disappear. Never delete `.git`: it is the repository history.
5. **Copy the new version in.** Open the extracted folder, select everything
   (hidden files shown), copy, and paste into the repository folder.
6. **Check in GitHub Desktop.** The *Changes* tab lists modified, new and
   deleted files. If *every* file shows as changed although only a few
   changed, line endings were altered by an editor; do not open the files in a
   Windows editor before committing.
7. **Commit.** Summary `Rhenium Mail Gateway vX.Y.Z`, then **Commit to main**.
8. **Push.** Top bar: **Push origin**.
9. **Wait for the tests.** On github.com: **Actions** › **CI**. The run for your
   commit must finish with a green check mark (about 10 minutes). It runs the
   unit tests (also with the race detector), checks the scripts, builds both
   architectures and the release archives, installs, updates, rolls back and
   uninstalls the gateway on a real systemd host, and tests the installer's
   platform detection and signature checks on ten distributions.

---

## 3. Publishing the release

Only after CI is green.

1. On github.com open **Releases** › **Draft a new release**.
2. **Choose a tag** › type the version, for example `v0.1.0` › **Create new
   tag: v0.1.0 on publish**. Target: `main`.
3. **Release title**: `Rhenium Mail Gateway v0.1.0`.
4. **Description**: copy the section of `CHANGELOG.md` for this version, or
   leave it empty: the workflow then uses the changelog section.
5. Click **Publish release**.
6. Open **Actions** › **Release**. The workflow runs the tests, builds the
   archives, signs `SHA256SUMS`, creates the SBOM and provenance and attaches
   everything to the release (about 5 minutes).
7. Open the release page again. Under **Assets** you should see both `.tar.gz`
   archives, `SHA256SUMS`, `SHA256SUMS.sig` and the `.spdx.json`.

From now on `install.sh` installs this version, running gateways show the
update under System & Updates, and servers update with
`sudo /usr/local/lib/rhenium/update.sh`.

**Alternative with GitHub Desktop:** *History* tab › right-click your commit ›
**Create Tag…** › `v0.1.0` › **Push origin**. The release workflow creates the
release itself, with the notes from `CHANGELOG.md`.
(Command line: `git tag v0.1.0 && git push origin v0.1.0`.)

---

## 4. When something fails

- **Actions › Release shows a red X:** click the run, then the red step.
  - *"The repository secret RELEASE_SIGNING_KEY is missing"* › do section 1,
    then **Re-run all jobs**.
  - *"RELEASE_SIGNING_KEY does not match deploy/release-signing-key.pub"* › the
    secret contains a different key; paste the correct file content.
  - *"… is not a release tag"* › tags must look like `v1.2.3`.
  - Anything else: copy the red log lines and send them for analysis.
- **The release has no assets:** the workflow failed (see above). After fixing
  it, use **Actions** › **Release** › **Run workflow**, enter the tag and run
  it; the assets are added to the existing release.
- **CI is red:** do not publish. Open the failed run and send the log of the
  failed step.
- **Wrong release published:** on the release page click the pencil ›
  **Delete this release**, delete the tag as well (repository › *Tags* › the
  tag › *Delete*), fix the problem and publish again.

---

## 5. Version numbers

The version shown by `rhenium version` and in the web UI comes from the tag;
nothing has to be edited in the code. Use `vMAJOR.MINOR.PATCH` (`v0.2.0`,
`v0.2.1` for a bug fix) and add a matching `## vX.Y.Z` section to
`CHANGELOG.md` before committing. Database migrations run automatically
during `update.sh`; a release must never change an existing migration file.

---

## 6. Repository presentation

Done once in the GitHub web interface.

**About** (start page › gear icon next to *About*):

- *Description*:
  `Self-hosted outbound SMTP relay for internal infrastructure: per-system authentication, sender policy and rewriting, DKIM, rate limits, duplicate-storm suppression, circuit breakers, queue with failover. Single static Go binary.`
- *Topics*: `smtp`, `smtp-relay`, `smart-host`, `mail-gateway`, `dkim`,
  `email`, `self-hosted`, `golang`, `security`, `infrastructure`, `sysadmin`.
- Tick *Releases*; untick *Packages* and *Deployments* if unused.

**Social preview** (*Settings* › *General* › *Social preview* › *Edit* ›
*Upload an image*): upload `docs/assets/social-preview.png` (1280 × 640).

The banner at the top of the README is `docs/assets/banner-github.svg`.
