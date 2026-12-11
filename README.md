# PQ-BLE-HANDSHAKE

**Post-quantum protected communication over Bluetooth Low Energy on resource-constrained embedded hardware.**

**Reusing PQ-BLE in a new project?** Start with the [v1.3 integration guide](docs/porting-v13.md) for the C source list, platform dependencies and Windows client. The current demo authenticates a session and exchanges two encrypted PING/PONG pairs. The [v1.3 specification and hardware observations](docs/research/v1.3-protocol-specification.md) describe the tested Windows and Nordic setup.

**v1.3.1 maintenance update.** The Windows client loads the shared Numeric Comparison prompt directly. In the session runner, the SAS prompt and hybrid traffic adapter load only for v0.8. The Nordic build includes the CP2 diagnostic source only for v1.0 and v1.1. The Windows demo uses [requirements-runtime.txt](requirements-runtime.txt), and the development environment uses [requirements.txt](requirements.txt). The protocol version on the wire is still `0x13`.

PQ-BLE-HANDSHAKE is a research proof of concept built around a **Windows PC Central** and an **nRF54L15 DK Peripheral**. It contains two completed, hardware-validated BLE/PQ protocol architectures and a completed experimental comparison between them:

- **v0.7** — application-level hybrid **ML-KEM-768 + ephemeral P-256 ECDH**, application SAS/FINISHED authentication, and AES-256-GCM traffic;
- **v1.0** — **BLE Security Mode 1 Level 4 + ML-KEM-768**, transcript-bound FINISHED confirmation, and AES-256-GCM application traffic.

Both use standard BLE GATT transport without modifying the Bluetooth stack.

The frozen, validated **v0.7/v1.0 baselines remain unchanged in behavior**.
Their **v0.8/v1.1 session-resumption extensions are now software validated and
core-hardware validated** on the Windows ↔ nRF54L15 DK path. v0.8 preserves the
v0.7 authenticated application data plane, while v1.1 preserves v1.0 CP4
framing and keeps BLE SMP L4 mandatory.

The new design persists **`K_RESUME`, never traffic keys**, and derives fresh
directional keys for every resume from a fresh session ID and fresh Central /
Peripheral nonces. Ticket policy is **24 hours / at most 100 successful
resumes**. The Peripheral ticket is **RAM-only**: DK reboot loses the application
ticket but can retain the BLE bond, causing authenticated full-handshake
fallback. In v1.1, a BLE bond and an application ticket are separate; bonded-L4
application resume skips ML-KEM only when a valid ticket is also present.

The core hardware campaigns cover full bootstrap, repeated resume, authenticated
application traffic, fail-closed/replay checks and recovery. v1.1 additionally
covers DK-reboot fallback and bond deletion/new pairing. The **100-successful-
resume** and **real 24-hour TTL** policy limits are intentionally deferred to a
later extended hardware campaign.

Central JSON ticket storage is local research/PoC storage, not OS secure storage.
See the [design](docs/research/session-resumption-design.md),
[v0.8 milestone](docs/research/milestones/v0.8-session-resumption.md),
[v1.1 milestone](docs/research/milestones/v1.1-session-resumption.md),
[software validation](docs/research/session-resumption-software-validation.md),
[v1.1 hardware audit](docs/research/session-resumption-v11-hardware-audit.md),
[hardware plan](docs/research/session-resumption-hardware-plan.md), and
[Session Resumption Evaluation](benchmarks/resumption/README.md).

> [!IMPORTANT]
> **v1.0 is complete through CP1–CP5.**
>
> The later comparison of frozen v0.7 and v1.0 is a separate **Post-v1.0 Comparative Evaluation**, organized as **EVAL-A through EVAL-E**.
>
> Historical benchmark identifiers still contain `CP6` (`PQBLE-CP6-SETUP-A`, `cp6c-*`, `cp6d-*`, etc.). In those artifacts, **CP6 is only the legacy/internal name of the post-v1.0 evaluation campaign**. It is retained for provenance and reproducibility and is not a sixth v1.0 implementation checkpoint.

---

## Status

| Track | Status |
|---|---|
| v0.7 authenticated hybrid protocol | **COMPLETE / hardware validated** |
| v1.0 SMP L4 + ML-KEM protocol | **COMPLETE / hardware validated through CP1–CP5** |
| Post-v1.0 Comparative Evaluation | **COMPLETE** |
| v0.8 hybrid + session resumption | **COMPLETE / software validated / core hardware validated** |
| v1.1 SMP L4 + ML-KEM + session resumption | **COMPLETE / software validated / core hardware validated** |
| v1.2 SMP L4 + ephemeral ML-KEM + session resumption | [Software and core hardware validated](docs/research/v1.2-protocol-specification.md#build-e-verifica) |
| v1.3 SMP L4 + pairwise PSK + ephemeral ML-KEM + session resumption | [Test software e prova sul DK](docs/research/v1.3-protocol-specification.md#stato-del-dk) |

### v1.0 checkpoints

| Checkpoint | Goal | Status |
|---|---|---|
| CP1 | SMP Security Mode 1 Level 4, Numeric Comparison, bonding, strict PQ GATT gate | **PASS on real hardware** |
| CP2 | ML-KEM-768 interoperability over authenticated L4 | **PASS on real hardware** |
| CP3 | Canonical transcript, ML-KEM-only KDF, `FINISHED_C` / `FINISHED_P`, `APP_SECURE` | **PASS on real hardware** |
| CP4 | Bidirectional AES-256-GCM application traffic | **PASS on real hardware** |
| CP5 | Cold/bonded/reconnect/reboot/multi-session lifecycle validation | **PASS on real hardware** |

The v1.0 release audit recorded **1064 passed, 1 skipped, 1 warning** on 2026-09-10. The warning is the known native liboqs `0.15.0` / liboqs-python `0.16.0` mismatch in the validated environment.

### Post-v1.0 evaluation stages

| Stage | Scope | Status |
|---|---|---|
| **EVAL-A** | Reproducible measurement infrastructure and provenance | **COMPLETE** |
| **EVAL-B** | Repeated hardware latency campaign | **COMPLETE** |
| **EVAL-C** | Firmware resources, stack high-water, GATT observations, passive BLE captures | **COMPLETE** |
| **EVAL-D** | Hardware negative/security validation | **COMPLETE — 9/9 PASS** |
| **EVAL-E** | Final architectural and experimental comparison | **COMPLETE** |

---

## Research objective

The project investigates practical ways to add post-quantum key establishment to BLE communication on constrained embedded hardware.

The central research comparison is between two architectures:

1. **v0.7 — application-defined hybrid security**\
   Classical and post-quantum contributions are combined inside the application protocol.

2. **v1.0 — layered BLE + PQ security**\
   Standard BLE SMP Level 4 handles classical authenticated association and BLE link protection, while ML-KEM independently establishes post-quantum application key material.

The completed evaluation compares these designs in:

- architecture;
- end-to-end latency;
- firmware FLASH/RAM;
- crypto-worker stack use;
- GATT/API behavior;
- passive BLE visibility;
- negative/security behavior.

---

# Protocol architectures

## v1.0 — BLE SMP Level 4 + ML-KEM-768

v1.0 is a **layered classical/post-quantum design**:

```text
Application PING/PONG
        |
        v
AES-256-GCM application channel
        |
        | directional keys / IVs / counters
        v
ML-KEM-derived application keys
        |
        | transcript-bound HKDF-SHA256
        | FINISHED_C / FINISHED_P
        v
ML-KEM-768
        |
        v
protected PQ GATT
        |
        v
BLE SMP Security Mode 1 Level 4
        |
        | authenticated LE Secure Connections
        | Numeric Comparison + bonding
        v
encrypted BLE link
```

BLE SMP uses classical P-256 internally and provides authenticated BLE association and link protection.

ML-KEM-768 provides the application-layer post-quantum shared secret:

```text
SS_MLKEM
```

`SS_MLKEM` alone is used as the application KDF input.

v1.0 therefore has:

- no application P-256 ECDH;
- no application SAS;
- no `SS_MLKEM || SS_ECDH` combiner;
- no export of the SMP DHKey;
- no export or use of the BLE LTK in the application KDF.

> [!NOTE]
> v1.0 is **not** a hybrid key agreement.
>
> It provides classical authenticated BLE L4 below post-quantum ML-KEM application key establishment. It must not be described as providing post-quantum peer-identity authentication.

Full milestone:

[`docs/research/milestones/v1.0-smp-l4-mlkem-final.md`](docs/research/milestones/v1.0-smp-l4-mlkem-final.md)

---

## v0.7 — Application-level ML-KEM + P-256 hybrid

v0.7 is the retained application-level hybrid baseline.

BLE SMP is intentionally disabled:

```text
CONFIG_BT_SMP=n
```

Its application protocol combines:

```text
ML-KEM-768
    +
ephemeral application P-256 ECDH
    |
    v
SS_MLKEM || SS_ECDH
    |
    v
HKDF-SHA256
    |
    +--> application SAS
    +--> FINISHED
    +--> AES-256-GCM traffic
```

The exact hybrid KDF input is:

```text
u16be(32) || SS_MLKEM || u16be(32) || SS_ECDH
```

The application transcript binds the protocol domain/version, roles, session identifier, ML-KEM public key and ciphertext, and both P-256 public keys. Human comparison of the six-digit application SAS precedes FINISHED and secure-channel activation.

Full milestone:

[`docs/research/milestones/v0.7-authenticated-hybrid-secure-channel.md`](docs/research/milestones/v0.7-authenticated-hybrid-secure-channel.md)

---

## v0.7 vs v1.0

| Aspect | v0.7 | v1.0 |
|---|---|---|
| BLE SMP | Disabled | Security Mode 1 Level 4 |
| Classical authentication | Application SAS + FINISHED | LE Secure Connections Numeric Comparison + bonding |
| Application P-256 ECDH | Yes | No |
| ML-KEM | ML-KEM-768 | ML-KEM-768 |
| Application KDF input | `SS_MLKEM \|\| SS_ECDH` | `SS_MLKEM` only |
| SMP secret mixed into app KDF | N/A | No |
| BLE link encryption | No SMP | Yes |
| Application confirmation | FINISHED | `FINISHED_C` / `FINISHED_P` |
| Application AEAD | AES-256-GCM | AES-256-GCM |
| Replay protection | Strict directional sequence numbers | Strict directional sequence numbers |
| Bonding | No SMP bonds | Persistent SMP bonding |
| Session after reconnect | Fresh hybrid session | Fresh ML-KEM/application session even when bond persists |

---


## v1.3 — Autenticazione applicativa mutua

Il profilo `0x13` richiede BLE L4 e una PSK casuale da 256 bit per coppia. Il full handshake combina PSK e ML-KEM-768 effimero. La ripresa verifica la credenziale corrente insieme a un ticket della stessa generazione e produce nuove chiavi e IV AES-256-GCM. La credenziale Windows è protetta con DPAPI. Il DK riceve la credenziale via USB e la mantiene in RAM fino al reset.

```powershell
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\scripts\build_v1_cp3.ps1 -Profile v13 -BuildDirectory C:\pq_ble\firmware\build_v13_local
```

Creare la coppia locale una sola volta.

```powershell
.\.venv\Scripts\python.exe -m src.central.v13 --pair laboratorio create
```

Caricare la credenziale a ogni avvio del DK. Chiudere prima il terminale seriale e premere RESET quando la CLI lo chiede.

```powershell
.\.venv\Scripts\python.exe -m src.central.v13 --pair laboratorio load-dk --port COM7
```

Per la console, usare la porta che mostra il banner Zephyr dopo RESET, a 115200 baud, 8N1 e senza controllo di flusso. Sul DK della prova è COM7. Il firmware emette `PQ13-BOOT` in attesa della credenziale e `PQ13-OK` quando la accetta. La CLI conferma il caricamento e il DK inizia ad annunciare `PQ-BLE-v1.3`.

### Riabbinamento dopo la rimozione dell’associazione Windows

Se PowerShell riporta `paired=False` e il pairing termina con `FAILED` prima del confronto numerico, controllare COM7. La riga `Stored DK bond found` indica che il DK conserva ancora il bond del PC. Nella prova, il riabbinamento dalle impostazioni Bluetooth di Windows ha risolto questo stato.

1. Lasciare il DK acceso, riaprire COM7 dopo `load-dk` e terminare eventuali comandi `run` in corso.
2. In Windows aprire **Impostazioni → Bluetooth e dispositivi → Aggiungi dispositivo → Bluetooth** e selezionare **PQ-BLE-v1.3**.
3. Confrontare le nuove sei cifre di Windows con `NUMERIC COMPARISON VALUE` su COM7. Se coincidono, premere **BUTTON 0** sul DK e confermare in Windows. Se differiscono o Windows non mostra un codice, annullare il tentativo. Il pulsante **BUTTON 3** cancella tutti i bond salvati sul DK.

### Verifica sul DK

Dopo il provisioning, eseguire un comando alla volta. Al primo abbinamento la CLI può chiedere il confronto numerico. Verificare che il codice corrisponda a quello su COM7, premere **BUTTON 0** e digitare `yes` nella CLI. Se i codici differiscono, premere **BUTTON 1** e digitare `no`. Attendere `APP_SECURE` prima del comando successivo e lasciare il DK acceso per tutte e tre le prove.

```powershell
.\.venv\Scripts\python.exe -m src.central.v13 --pair laboratorio run --full
.\.venv\Scripts\python.exe -m src.central.v13 --pair laboratorio run --full
.\.venv\Scripts\python.exe -m src.central.v13 --pair laboratorio run
```

Il log deve mostrare `level=L4`, due `full: APP_SECURE` e infine `bonded resume: APP_SECURE` con `riprese 1`. Dopo un riabbinamento riuscito, entrambi i full sono `bonded full`. Ogni sessione deve riportare due scambi AES-GCM. [Specifica v1.3 e risultati sul DK](docs/research/v1.3-protocol-specification.md#ripetizione-manuale-dopo-una-nuova-associazione-windows)

## v0.8 / v1.1 — Application session resumption

The post-baseline extensions keep the frozen v0.7/v1.0 cryptographic
architectures but add a dedicated authenticated application-resumption layer.

Common properties:

```text
persist K_RESUME
never persist old traffic keys
        |
        +--> fresh session_id
        +--> fresh nonce_C
        +--> fresh nonce_P
        +--> fresh directional application keys
```

The resume exchange is mutually authenticated and uses four messages:

```text
RESUME_INIT      104 B
RESUME_ACCEPT     72 B
RESUME_FINISH_C   40 B
RESUME_FINISH_P   40 B
```

A successful control exchange is therefore **256 application bytes** before
GATT/L2CAP/Link Layer overhead.

Ticket policy:

- 32-byte dedicated `K_RESUME`;
- 24-hour lifetime without renewal;
- at most 100 successful resumes;
- failed/time-out/replayed attempts do **not** consume the successful-use count;
- Peripheral ticket is RAM-only;
- replay cache covers authenticated INIT pairs;
- fresh directional traffic state is installed after every successful resume.

### v0.8

v0.8 keeps SMP disabled and retains the frozen v0.7 full bootstrap:

```text
ML-KEM-768
+
ephemeral application P-256 ECDH
+
human SAS
+
FINISHED
```

A successful resume skips ML-KEM, application P-256 and SAS, then uses the
unchanged v0.7 application data plane: three 6-byte `PING n` / `PONG n`
rounds in **43 B** protected frames.

Core Windows ↔ DK hardware validation covers full bootstrap, application resume,
repeated positive recovery and negative INIT/ACCEPT/FINISH replay/authentication
checks.

### v1.1

v1.1 keeps **BLE Security Mode 1 Level 4 mandatory**. The full path is:

```text
SMP L4
-> ML-KEM-768
-> CP3 FINISHED
-> ticket
-> CP4 APP_SECURE
```

A bonded resume is:

```text
restore authenticated L4
-> authenticated application resume
-> fresh app keys / IVs
-> CP4 APP_SECURE
```

No SMP DHKey/LTK is mixed into `K_RESUME`.

Final hardware validation demonstrates:

- cold Numeric Comparison + L4 + full ML-KEM/CP3;
- two authenticated 51 B CP4 round trips;
- repeated bonded resume without new Numeric Comparison or ML-KEM;
- DK reboot with BLE bond retained but RAM ticket lost;
- controlled `RESUME_REJECT` followed by automatic full ML-KEM fallback;
- resume again after the fallback ticket is reissued;
- pre-L4 resume denial;
- bad INIT MAC, duplicate INIT, tampered ACCEPT and replayed old `FINISH_C`;
- ticket retention and successful recovery after negative attempts;
- BLE bond deletion forces a new Numeric Comparison/full handshake and cannot
  be bypassed by application resumption.

The final v1.1 audit build records **283,488 B FLASH / 122,056 B RAM** and passed
**502 targeted tests** plus **1290 passed / 1 skipped** in the full software
suite. The first-CP4 hardware audit and fix are documented in
[`docs/research/session-resumption-v11-hardware-audit.md`](docs/research/session-resumption-v11-hardware-audit.md).

> [!NOTE]
> The **100 successful resumes** and **real 24-hour TTL expiry** are deferred
> extended/long-duration hardware tests. The core v0.8/v1.1 hardware validation
> does not claim those two real-time limits yet.


## Riconnessione e overhead: v0.7 vs v1.0

È importante distinguere **overhead del singolo messaggio**, **overhead dell'handshake** e **overhead di riconnessione**.

### Riconnessione

Il primo PoC del progetto includeva un meccanismo Python di **session resumption**: la stessa session key poteva essere riutilizzata fino al primo limite tra **24 ore** e **100 resume riusciti**. Il resume applicativo richiedeva circa **30 B** di messaggi applicativi (`21 B` request + `9 B` response, prima dell'overhead GATT). Questo meccanismo appartiene però al prototipo storico e **non è una funzionalità del profilo hardware v0.7 finale**.

Nel **v0.7 hardware** usato nella comparazione non esiste bonding SMP e non è stata completata una session-resumption persistente sul DK. Una nuova connessione esegue quindi nuovamente il percorso applicativo ibrido ML-KEM + P-256, SAS e FINISHED.

Nel **v1.0**, invece, il bond BLE persiste. Dopo il primo pairing cold, una riconnessione bonded può ripristinare direttamente un link BLE Security Mode 1 Level 4 autenticato senza ripetere la Numeric Comparison. Il bond però **non conserva la sessione applicativa**:

```text
bond BLE persistente
        !=
sessione applicativa persistente

bonded L4
    ->
nuovo ML-KEM
    ->
nuovo CP3
    ->
nuove K_APP_C2P / K_APP_P2C
    ->
counter CP4 da zero
```

Quindi il bonding riduce il costo di autenticazione BLE nelle riconnessioni, ma nella v1.0 attuale non elimina il nuovo handshake ML-KEM applicativo.

### Overhead del singolo messaggio

I due data-plane hanno formati diversi.

| Profilo | Overhead applicativo fisso | Frame del workload validato |
|---|---:|---:|
| v0.7 | **37 B** | 6 B plaintext -> 43 B |
| v1.0 | **35 B** | 16 B plaintext -> 51 B |

Nel v0.7 l'overhead applicativo include sequence number, tipo, IV esplicito e tag AES-GCM. Nel v1.0 l'IV non viene trasmesso nel frame: viene derivato deterministicamente dalla chiave direzionale, dal `session_id` e dal sequence number. Per questo, **a parità di plaintext, il frame applicativo v1.0 è 2 B più piccolo**.

Questo non significa automaticamente che v1.0 abbia meno overhead totale radio. v1.0 usa infatti anche la cifratura/autenticazione BLE Link Layer di L4, mentre v0.7 lascia SMP disabilitato. L'overhead Link Layer, la frammentazione ATT/L2CAP e le eventuali ritrasmissioni non sono inclusi nei 35/37 B.

### Overhead dell'handshake e della riconnessione

Architetturalmente v1.0 elimina dal protocollo applicativo il P-256 ECDH e il SAS di v0.7, ma aggiunge BLE SMP L4. In una connessione **cold** deve quindi eseguire la Numeric Comparison BLE; in una connessione **bonded** questa cerimonia non viene ripetuta.

Tuttavia, anche in bonded mode v1.0 esegue un nuovo ML-KEM e una nuova sessione applicativa. Per questo i risultati misurati non supportano la frase "v1.0 ha sempre meno overhead di riconnessione":

```text
v0.7 secure_machine mean        = 3584.773 ms
v1.0 bonded secure_machine mean = 5446.180 ms
```

Il vantaggio del bonding è quindi soprattutto la **rimozione del nuovo pairing/Numeric Comparison e il ripristino automatico del link autenticato**, non l'eliminazione dell'handshake post-quantum applicativo.

Infine, i PCAP v1.0 diventano opachi dopo l'attivazione della cifratura BLE senza esportare la LTK; i dati raccolti non permettono quindi di affermare che il totale di byte over-the-air di v1.0 sia inferiore a quello di v0.7.

---

# v1.0 flow

1. **Establish BLE L4.**\
   Protected PQ GATT operations remain unavailable before authenticated Level 4.

2. **Verify the live security state.**\
   The Central requires L4, Secure Connections, authentication, a 16-byte encryption key, the PQ gate open, and the v1.0 profile active.

3. **Exchange ML-KEM material.**\
   The Central reads the **1184 B** ML-KEM-768 public key, encapsulates, and writes the **1088 B** ciphertext. The validated MTU 247 path uses five ciphertext fragments.

4. **Bind the transcript.**\
   The Central sends `START_CP3`; the DK decapsulates on the crypto worker and returns `READY_CP3`.

5. **Confirm keys.**\
   `FINISHED_C` and `FINISHED_P` provide explicit bidirectional key confirmation before `APP_SECURE`.

6. **Exchange application data.**\
   CP4 uses independent AES-256-GCM keys and 64-bit counters for C→P and P→C.

7. **Retire state on disconnect/failure.**\
   A new connection establishes fresh ML-KEM/application state even when the BLE bond is reused.

See the v1.0 milestone for the exact transcript, HKDF labels, FINISHED construction, and state machines.

---

# Secure application traffic

The v1.0 CP4 frame is:

```text
PQV1 | version | subtype | payload_len | seq | msg_type | plaintext_len | ciphertext | tag
  4       1         1          2          8       1            2              N        16
```

Properties:

- AES-256-GCM;
- 16-byte tag;
- session- and direction-bound AAD;
- separate C→P / P→C keys and IV bases;
- strict 64-bit directional sequence numbers;
- duplicates, gaps, replay, and reordering rejected;
- `UINT64_MAX` reserved.

Frame overhead is **35 B**.

The active v1.0 hardware workload uses a 16-byte application challenge, producing a **51 B** protected frame. Minimum ATT MTU is **54**; hardware runs used **247**.

---

# Post-v1.0 Comparative Evaluation

The completed comparison uses frozen v0.7 and v1.0 protocol baselines.
The [evaluation guide](docs/research/post-v1-comparative-evaluation.md) records
EVAL-A through EVAL-E completion and the reproducibility methodology.

For reproducibility, existing benchmark internals keep their original CP6 naming:

```text
benchmarks/post_v1/
PQBLE-CP6-SETUP-A
cp6c-...
cp6d-...
```

**CP6 in benchmark artifacts means only the historical benchmark campaign identifier.**

The public/documentation naming is now:

```text
Post-v1.0 Comparative Evaluation
EVAL-A -> EVAL-B -> EVAL-C -> EVAL-D -> EVAL-E
```

No protocol checkpoint was added after v1.0 CP5.

---

## Final latency results

Retained successful strata:

| Scenario | n | Mean `secure_machine_ms` | Median |
|---|---:|---:|---:|
| v0.7 hybrid | 30 | **3584.773 ms** | **3091.119 ms** |
| v1.0 bonded | 30 | **5446.180 ms** | **5459.655 ms** |
| v1.0 cold | 5 | unavailable as pure machine time | unavailable |

The measured v1.0 bonded mean is approximately **51.9% higher** than the v0.7 mean.

This is an **end-to-end implementation result**, not a primitive-cryptography comparison.

Central ML-KEM encapsulation was effectively unchanged:

```text
v0.7 mean:        0.653 ms
v1.0 bonded mean: 0.638 ms
```

The larger observed differences appear mainly in host/BLE/GATT phases such as public-key read and ciphertext transport. The result must therefore **not** be summarized as “ML-KEM is slower in v1.0”.

For the five cold v1.0 runs:

```text
secure_wall_ms mean   = 8333.861 ms
secure_wall_ms median = 6650.285 ms
```

Cold wall time includes interactive Numeric Comparison. A complete machine-only cold timing boundary was not available.

### Application RTT caveat

The frozen workloads differ:

```text
v0.7: 3 x 6 B PING/PONG, 43 B protected frame
v1.0: 2 x 16 B challenge/response, 51 B protected frame
```

Application RTT is therefore **not** a matched-payload cross-profile benchmark.

---

## Firmware resources

| Metric | v0.7 | v1.0 | Delta |
|---|---:|---:|---:|
| FLASH | **225,652 B** | **279,428 B** | **+53,776 B (+23.8%)** |
| RAM | **106,048 B** | **109,464 B** | **+3,416 B (+3.2%)** |
| Crypto-worker stack allocation | 28,672 B | 28,672 B | 0 |
| Observed crypto-worker peak | **24,264 B** | **24,264 B** | 0 |

The observed peak is about **84.6%** of the configured worker stack, leaving **4,408 B** headroom in the measured runs.

---

## Passive BLE observations

### v0.7 dedicated capture

```text
run:       cp6c-v07-hybrid-20260913T115408
packets:   716
duration:  8.145325 s
ATT:       95
SMP:       0
```

The connection was followed through `LL_TERMINATE_IND`. The ATT-level trace exposes the GATT transport because SMP link encryption is disabled.

Observed **4710 LL payload bytes** are not total over-the-air bytes or airtime.

### v1.0 cold

```text
packets:   512
duration:  7.605352 s
ATT:       50
SMP:       9
```

The sniffer observed the LE Secure Connections pairing sequence up to the transition into encrypted link traffic.

### v1.0 bonded

```text
packets:   37
duration:  0.945367 s
ATT:       0
SMP:       1
```

Without the LTK, the passive sniffer cannot decode later ATT/GATT traffic after BLE link encryption.

The v1.0 captures therefore demonstrate the **link-layer visibility difference**; they are not complete total-traffic or airtime measurements.

---

## Negative/security validation

Final hardware result:

```text
v0.7: 7/7 PASS
v1.0: 2/2 PASS
total: 9/9 PASS
```

v0.7 validates:

- SAS rejection;
- corrupted `FINISHED_C`;
- application access before FINISHED;
- C→P AES-GCM tamper;
- C→P replay;
- P→C local-copy tamper;
- P→C local-copy replay.

The two P→C tests are **receiver-local Central checks**, not over-the-air BLE packet injection.

v1.0 validates:

- all four protected PQ GATT operations denied before L4;
- explicit PC Numeric Comparison rejection leaves the peer unpaired and protected PQ GATT inaccessible after reconnect.

Milestone:

[`docs/research/milestones/eval-d-hardware-negative-validation.md`](docs/research/milestones/eval-d-hardware-negative-validation.md)

---

## Final interpretation

The experiment shows a trade-off rather than a single winner.

**v0.7**

- lower measured machine-time latency;
- lower FLASH and RAM footprint;
- classical/PQ hybrid and authentication logic implemented in the application layer.

**v1.0**

- higher measured footprint and end-to-end overhead;
- standard BLE L4 handles classical association and link protection;
- ML-KEM independently supplies post-quantum application key establishment;
- cleaner separation between BLE security and PQ application cryptography;
- encrypted BLE link hides post-encryption ATT/GATT from a passive observer without the LTK.

The comparison does **not** justify saying that v1.0 is slower because of ML-KEM, nor that either design dominates every dimension.

Final analysis:

[`docs/research/milestones/eval-e-final-comparative-analysis.md`](docs/research/milestones/eval-e-final-comparative-analysis.md)

---

# Hardware and software environment

| Component | Validated environment |
|---|---|
| Peripheral | Nordic nRF54L15 DK |
| Board | `nrf54l15dk/nrf54l15/cpuapp` |
| nRF Connect SDK | **3.0.0** |
| Zephyr | **4.0.99 / v4.0.99-ncs1** |
| Central | Windows PC |
| Python | **3.13.3** |
| Bleak | **3.0.2** |
| liboqs-python | **0.16.0** |
| native liboqs | **0.15.0** in the audited environment |
| ATT MTU | **247** |
| Passive sniffer | nRF52840 USB Dongle |
| Capture stack | Nordic nRF Sniffer 4.1.1 / Wireshark-TShark 4.4.7 / Npcap 1.80 |

The validated v1.0 pairing path uses Windows WinRT custom pairing. Equivalent real-hardware validation is not claimed for other host OS backends.

---

# Firmware profiles

| Profile | Configuration | Purpose |
|---|---|---|
| v0.7 | `firmware/prj.conf` | Hybrid application baseline, SMP disabled |
| v1.0 | `prj.conf` + `firmware/v1_smp_l4_mlkem.conf` | SMP L4 + ML-KEM layered architecture |
| v0.8 | v0.7 base + resumption profile | Frozen v0.7 full path + application resumption |
| v1.1 | v1.0 base + `firmware/v11_smp_l4_mlkem_resume.conf` | Mandatory L4 + ML-KEM full path + application resumption |

Important v1.0 BLE settings include:

```text
CONFIG_BT_SMP=y
CONFIG_BT_SMP_SC_ONLY=y
CONFIG_BT_SMP_ENFORCE_MITM=y
CONFIG_BT_SMP_MIN_ENC_KEY_SIZE=16
CONFIG_BT_BONDABLE=y
CONFIG_BT_SETTINGS=y
CONFIG_SETTINGS=y
```

All four profiles use the nRF54L15 DK crypto worker and vendored `mlkem-native`.

---

# Build and run

## Python environment

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

The native liboqs shared library must also be installed and discoverable.

## v1.0 firmware

```powershell
cd firmware

west build -d build_v1 `
    -b nrf54l15dk/nrf54l15/cpuapp `
    -p always -- `
    '-DCONF_FILE=prj.conf' `
    '-DEXTRA_CONF_FILE=v1_smp_l4_mlkem.conf'

west flash -d build_v1
```

Cold v1.0 CP4 run:

```powershell
cd ..

python -m src.central.main `
    --v1-smp-l4-mlkem `
    --v1-cp4 `
    --v1-unpair-first `
    --log-level DEBUG
```

For a bonded run, preserve the existing bond.

Focused v1.0 runners remain available for CP1, CP2, CP3, and CP4 research testing. CP5 is a lifecycle campaign rather than a separate wire-protocol mode.

## v0.7 firmware

```powershell
cd firmware

west build -d build_v07 `
    -b nrf54l15dk/nrf54l15/cpuapp `
    -p always

west flash -d build_v07

cd ..

python -m src.central.main --phase7-auth-hybrid
```

---


## v0.8 / v1.1 session-resumption profiles

The repository build helper selects the explicit experimental profile:

```powershell
# v0.8
.\scripts\build_v1_cp3.ps1 -Profile v08 -BuildDirectory C:\pq_ble\firmware\build_v08

python -m src.central.main --v08-resume-hybrid --resume-full
python -m src.central.main --v08-resume-hybrid

# v1.1
.\scripts\build_v1_cp3.ps1 -Profile v11 -BuildDirectory C:\pq_ble\firmware\build_v11

python -m src.central.main --v11-smp-l4-mlkem-resume --resume-full
python -m src.central.main --v11-smp-l4-mlkem-resume
```

For v1.1, normal mode automatically chooses between bonded application resume
and authenticated full ML-KEM fallback according to the live L4/bond/ticket
state.


# Testing

From the repository root:

```powershell
python -m pytest -q
python -m compileall -q src tests benchmarks
git diff --check
```

The frozen v1.0 release audit recorded:

```text
1064 passed
1 skipped
1 warning
```

The final v1.1 first-CP4/session-resumption audit later recorded:

```text
targeted CP3/CP4/CP5/resumption: 502 passed
full suite:                      1290 passed, 1 skipped
compileall:                      PASS
git diff --check:                PASS
```

The known liboqs `0.15.0` / liboqs-python `0.16.0` version warning remains in
the validated environment.

Hardware validation is separate from software regression and now includes real
v0.8/v1.1 session-resumption runs in addition to BLE pairing/bonding, ML-KEM
transport, DK decapsulation, FINISHED, AES-GCM application traffic, lifecycle
tests, passive captures, and the post-v1.0 comparative campaign.

---

# Repository structure

```text
pq-ble-handshake/
├── README.md
├── REQUIREMENTS.md / requirements.txt
│
├── firmware/
│   ├── src/                         v0.7 / v1.0 + v0.8 / v1.1 extensions
│   ├── third_party/mlkem-native/
│   ├── prj.conf                     v0.7 profile
│   ├── v1_smp_l4_mlkem.conf         v1.0 overlay
│   └── v11_smp_l4_mlkem_resume.conf v1.1 resumption overlay
│
├── src/
│   ├── central/                     BLE / WinRT / protocol runners
│   └── common/                      framing and crypto helpers
│
├── tests/
│   ├── native_v1/
│   └── native_resume/
│
├── benchmarks/
│   ├── post_v1/                     comparative-evaluation harness
│   ├── resumption/                   session-resumption evaluation harness
│   └── results/                     measurement artifacts
│
├── docs/
│   ├── research/milestones/
│   ├── research/logs/
│   ├── captures/
│   └── images/
│
├── scripts/
├── report/
├── experimental/                    historical Python Peripheral paths
└── data/keys/                       legacy session-store location
```

The hardware Peripheral is `firmware/`. Historical Python Peripheral/session-resumption paths are not part of the v1.0 hardware architecture.

---

# Evidence and reproducibility

The project distinguishes:

1. software regression;
2. firmware builds/resource reports;
3. real Windows ↔ nRF54L15 DK protocol runs;
4. passive nRF52840/Wireshark observations;
5. post-v1.0 comparative measurements.

Raw evaluation artifacts are stored under:

```text
benchmarks/results/post_v1/
benchmarks/results/session_resumption/
```

The benchmark dataset preserves original run IDs and CP6 labels for traceability.

The documentation layer uses **EVAL-A through EVAL-E** to avoid confusing the comparison campaign with the v1.0 CP1–CP5 implementation checkpoints.

---

# Security scope and limitations

This repository is a research proof of concept, not a Bluetooth SIG standard or production security product.

Important boundaries:

- v1.0 BLE peer authentication remains classical because LE Secure Connections uses P-256;
- ML-KEM provides post-quantum application key establishment, not post-quantum identity authentication;
- v1.0 never combines SMP secret material with `SS_MLKEM`;
- v0.7 and v1.0 are different architectures and should not both be described as hybrid key agreements;
- application RTT is not directly comparable because the frozen workloads differ;
- passive v1.0 captures become opaque after BLE encryption without the LTK;
- GATT/API counters are not ATT/LL packet counts or radio airtime;
- no energy measurements were performed;
- side-channel resistance was not experimentally characterized;
- negative tests validate implemented failure paths but are not a formal security proof;
- human SAS/Numeric Comparison is research interaction, not an unattended deployment UX;
- Central resumption-ticket JSON storage is research/PoC storage, not OS secure storage;
- the 100-successful-resume cap and real 24-hour TTL are not yet long-duration hardware-validated.

---

# Version history

```text
v0.7
application hybrid
ML-KEM-768 + application P-256 ECDH
        |
        v
hardware-validated authenticated channel
        |
        v
v1.0
BLE SMP Security Mode 1 Level 4
+
ML-KEM-768
+
FINISHED
+
AES-256-GCM
        |
        v
CP1 -> CP5 COMPLETE
        |
        v
Post-v1.0 Comparative Evaluation
EVAL-A -> EVAL-E COMPLETE
        |
        +--------------------+
        |                    |
        v                    v
v0.8                       v1.1
v0.7 full path             v1.0 full path
+ application resume       + application resume
        |                    |
        v                    v
CORE HARDWARE VALIDATED    CORE HARDWARE VALIDATED
```

Earlier protocol milestones remain in the repository for research traceability.

---

# Final result

The project now provides:

- two frozen, completed real-hardware BLE/PQ baseline protocols: v0.7 and v1.0;
- two software- and core-hardware-validated application-resumption extensions:
  v0.8 and v1.1;
- a validated layered v1.0/v1.1 architecture in which BLE L4 and ML-KEM remain
  separate security layers;
- successful real-hardware v1.1 cold full, repeated bonded resume, DK-reboot
  fallback, negative/replay recovery and bond-deletion/new-pairing lifecycle;
- a retained v0.7/v0.8 application-level hybrid research track;
- a reproducible comparative benchmark framework;
- repeated latency/resource/radio observations;
- **9/9 frozen-baseline hardware negative/security tests PASS**, plus the
  session-resumption negative/lifecycle hardware checks documented in the
  v0.8/v1.1 milestones;
- a final architectural comparison and a dedicated v1.1 first-CP4 hardware
  audit.

The measured frozen-baseline results show that **v0.7 is lighter and faster in
the current implementation**, while **v1.0 provides a cleaner integration with
standard BLE security and authenticated BLE link protection beneath
ML-KEM-derived application security**.

For continued development, **v1.1 is the active resumption-enabled extension of
the v1.0 architectural baseline**; v1.0 remains the frozen comparison baseline
and v0.7/v0.8 remain the application-hybrid reference track. The 100-resume and
24-hour-TTL hardware tests remain intentionally deferred.
