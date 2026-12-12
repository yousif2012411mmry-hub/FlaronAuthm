# FlaronAuth 0.1.0 — source project

Target: Paper 1.21.11, Java 21. Intended to run with `online-mode=false`, Geyser and Floodgate installed.

## Build
Install Maven 3.9+ and JDK 21, then run from this folder:

```bash
mvn clean package
```

The plugin jar will be created at `target/FlaronAuth-0.1.0.jar`.

## First test installation
1. Do NOT remove FrozenAuth yet.
2. Stop the test server and back up the entire server and the old auth data file.
3. Build the jar and put it in `plugins/` on a separate test server first.
4. Start once, then stop. Put a COPY of the old `data.yml` in `plugins/FlaronAuth/`.
5. Start and run `/fa import data.yml` as an operator.
6. Check the console import counts and test with a disposable account before any live migration.

The importer reads the old `players.<uuid>.name` and `players.<uuid>.password` fields. It does not edit the source file.

## Important limitations in this first source drop
- This is an initial source build, not a compiled or tested JAR. This environment cannot reach Paper's Maven repository, so the Paper API dependency could not be downloaded here.
- Premium ownership verification is NOT implemented yet. On an offline-mode server, a username is not proof of Microsoft/Minecraft ownership. `premium-auto-login` is intentionally false. Do not enable any name-only premium bypass.
- Bedrock bypass uses Floodgate's API via reflection.
- This initial build persists account hashes, IP and last-auth time in `players.yml`; it does not export plaintext passwords.
- Please test on a copy. Do not replace FrozenAuth on the live server until migration and all test cases pass.
