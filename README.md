# DICOM & DCMTK Security in 2026: Research Notes and Tutorial

> [!CAUTION]
> **For education and defence only.** This repository explains how medical imaging networks work, why they leak and break, and how they are protected. It contains **no** exploit code, no payloads, no fuzzing harnesses aimed at other people's systems, and no instructions for finding exposed imaging servers.
>
> Connecting to, querying, or retrieving images from a PACS you do not own or have written permission to test is **unauthorised access to a computer system and to health data**. It is a crime under laws such as the US Computer Fraud and Abuse Act [\[42\]][42] and India's IT Act 2000 (s.66, read with s.43) [\[46\]][46], and it puts real patients at risk. Apart from the one-time image build, which downloads packages and one sample file, every hands-on command in this guide runs in **an isolated Docker network on your own machine**, using a **public, synthetic-style test file**. Never use real patient data to learn.

This guide uses diagrams and tables to explain the security of **DICOM**, the standard behind almost every medical image, and of **DCMTK**, the open-source toolkit that many imaging products and scripts are built on. The story is a familiar one: a decades-old protocol built for a small, trusted environment that now runs on hostile networks. The guide also clears up some [common myths](#myths-vs-reality).

Versions, ports, CVE details, statistics, quotations and legal provisions were checked in December 2026 against the original sources: the DICOM standard, the DCMTK source tree and man pages, NVD, CISA, the published research, and the text of the laws. Sources are numbered and listed under [References](#references). Where something is my own assessment, the text says so.

---

## Table of contents

1. [TL;DR](#tldr)
2. [What DICOM is](#what-dicom-is)
3. [Hospital imaging architecture](#hospital-imaging-architecture)
4. [DICOM networking basics](#dicom-networking-basics)
5. [What DCMTK is](#what-dcmtk-is)
6. [Threat model](#threat-model)
7. [Attack classes](#attack-classes)
8. [Defences](#defences)
9. [Developer guidance](#developer-guidance)
10. [Compliance in India and globally](#compliance-in-india-and-globally)
11. [Myths vs reality](#myths-vs-reality)
12. [Safe learning lab](#safe-learning-lab)
13. [Legal and ethics](#legal-and-ethics)
14. [Timeline](#timeline)
15. [Glossary](#glossary)
16. [References](#references)
17. [Closing reminder](#closing-reminder)

---

## TL;DR

- **DICOM** is both a **file format** and a **network protocol** for medical images. The classic network protocol (DIMSE) dates from 1993 and, by default, has **no encryption and no real authentication** [\[3\]][3] [\[12\]][12].
- The identifier that most deployments rely on, the **AE title**, is a label of at most 16 characters sent in clear text. It is **not a password** [\[3\]][3]. The standard has had TLS, user identity, digital signatures and de-identification profiles for years (PS3.15) [\[5\]][5], but they are optional and under-used.
- The main real-world problem is boring: **imaging servers reachable from the internet with no protection**. In November 2019 Greenbone counted about **35 million studies, with 1.19 billion related images**, on unprotected servers [\[29\]][29]. Aplite found **3,806 servers in 111 countries** in 2023, with **less than 1%** using effective authorisation [\[31\]][31].
- **DCMTK** is the long-running open-source DICOM toolkit from OFFIS (Germany), in development since 1993 [\[18\]][18]. The current release is **3.7.1 (15 October 2026)** [\[19\]][19]. Like many C/C++ parsers of complex formats, it has a steady stream of memory-safety CVEs: an NVD keyword search returned **41 records**, 15 of them with 2026 IDs [\[24\]][24].
- **Patch lag is the developer's problem, not just the hospital's.** Two DCMTK CVEs published in November 2026 are fixed only in git, after 3.7.1 [\[24\]][24]. Debian 13 still ships 3.6.9 (I checked while building the lab).
- **De-identification is harder than deleting the patient name.** Identifiers hide in nested sequences, private tags, UIDs, and the pixels themselves [\[8\]][8].
- **The defences are known and mostly free:** keep DICOM off the internet, segment the imaging network, turn on mutual TLS, restrict peers, patch, log, and de-identify with a real profile [\[34\]][34].
- You can learn all of it **safely on one laptop**. The [lab](#safe-learning-lab) runs a sender and receiver in an isolated Docker network, first in plain text, then over TLS.

---

## What DICOM is

**DICOM** (Digital Imaging and Communications in Medicine) is the international standard for storing and exchanging medical images and related data. It is published in numbered parts (PS3.1, PS3.2 and so on) and is also adopted as **ISO 12052** [\[15\]][15]. A CT scanner, the hospital archive, and the radiologist's viewer are usually from three different vendors. DICOM is why they can talk to each other.

It helps to think of DICOM as **three things that share one data model**.

```mermaid
flowchart LR
    MODEL["One data model<br/>IODs, attributes, UIDs<br/>(PS3.3, PS3.5, PS3.6)"]
    FILE["Files<br/>DICOM Part 10 format<br/>(PS3.10)"]
    DIMSE["Classic network protocol<br/>DIMSE over the DICOM Upper Layer<br/>over TCP (PS3.7, PS3.8)"]
    WEB["DICOMweb<br/>REST over HTTP<br/>(PS3.18)"]
    MODEL --> FILE
    MODEL --> DIMSE
    MODEL --> WEB
    FILE -.->|"CD/DVD, USB, exports,<br/>research datasets"| USE1["Media and archives"]
    DIMSE -.->|"modality to PACS,<br/>PACS to workstation"| USE2["Inside the hospital"]
    WEB -.->|"web viewers, cloud,<br/>mobile apps"| USE3["Browsers and cloud"]
```

### Files vs network protocol

A **DICOM file** (Part 10 format) has a fixed layout [\[2\]][2]:

| Part of the file | Size | What it holds |
|---|---|---|
| **File Preamble** | 128 bytes | Anything. The standard "does not require any structure for this fixed size Preamble" [\[2\]][2]. This matters [later](#concept-malicious-and-polyglot-dicom-files). |
| **DICOM Prefix** | 4 bytes | The characters `DICM` |
| **File Meta Information** | variable | Group `0002` elements: which SOP class this is, which transfer syntax encodes the rest |
| **Data Set** | variable | The actual attributes (patient, study, series, image) and the pixel data |

The **network protocol** sends the same data sets between machines, but wraps them in commands (store this, find that) instead of a file header. The preamble is a file-only feature and is **not** transmitted over the classic network protocol [\[13\]][13].

### Data elements, IODs and SOP classes

Everything in DICOM is a **data element**: a tag such as `(0010,0010)`, a value representation (type), a length, and a value. `(0010,0010)` is *Patient's Name*. `(7FE0,0010)` is *Pixel Data*.

| Term | Meaning | Example |
|---|---|---|
| **IOD** (Information Object Definition) | A template that says which attributes describe a real-world object | "CT Image": patient, study, series, equipment, image modules |
| **Service** | Something you can do with an object | Store it, query for it, retrieve it |
| **SOP class** | An IOD **plus** a service. This is the unit two systems negotiate. | *CT Image Storage*, UID `1.2.840.10008.5.1.4.1.1.2` [\[9\]][9] |
| **SOP instance** | One concrete object, with its own unique identifier (UID) | One CT slice |
| **Transfer syntax** | How the bytes are encoded: byte order, explicit or implicit types, compression | *Implicit VR Little Endian* (`1.2.840.10008.1.2`), the default transfer syntax for DICOM [\[9\]][9] |

**Why this matters for security:** a DICOM parser has to handle hundreds of object types, nested sequences, private vendor tags, and a long list of transfer syntaxes that includes several image and video codecs. That is a very large attack surface for code that is usually written in C or C++.

### DICOMweb vs DIMSE

| | **DIMSE** (classic) | **DICOMweb** (PS3.18) |
|---|---|---|
| Transport | DICOM Upper Layer protocol directly on TCP [\[3\]][3] | HTTP |
| Store | C-STORE | **STOW-RS** (Studies Service, Store transaction) [\[10\]][10] |
| Query | C-FIND | **QIDO-RS** (Studies Service, Search transaction) [\[10\]][10] |
| Retrieve | C-MOVE, C-GET | **WADO-RS** (Studies Service, Retrieve transaction), plus the older **WADO-URI** [\[10\]][10] |
| Encryption | Optional TLS profile (PS3.15 Annex B) [\[5\]][5] | Whatever the web stack provides, normally HTTPS |
| Identity | AE titles, optional user identity negotiation [\[4\]][4] | Whatever the web stack provides (tokens, sessions) |
| Typical use | Modalities, PACS, workstations | Web viewers, cloud archives, apps |

> [!NOTE]
> DICOMweb is not automatically safer. It moves the problem to web security, where the usual tools apply: HTTPS, tokens and web access control. A DICOMweb endpoint with no access control leaks exactly the same images as an open DIMSE port.

---

## Hospital imaging architecture

```mermaid
flowchart LR
    subgraph ACQ["Acquisition"]
        MOD["Modalities<br/>CT, MR, X-ray, ultrasound"]
    end
    subgraph CORE["Imaging core"]
        RIS["RIS / HIS / EMR<br/>orders, schedules, reports"]
        MWL["Modality Worklist<br/>today's patient list"]
        PACS[("PACS / VNA<br/>image archive")]
        ROUTER["DICOM router /<br/>gateway"]
    end
    subgraph READ["Reading"]
        WS["Diagnostic workstation<br/>and viewers"]
        WEBV["Web viewer<br/>(DICOMweb)"]
    end
    subgraph EXT["Outside the hospital"]
        CLOUD[("Cloud PACS /<br/>backup archive")]
        TELE["Teleradiology<br/>provider"]
        VENDOR["Vendor remote<br/>support"]
    end

    RIS --> MWL
    MWL -->|"worklist query"| MOD
    MOD -->|"C-STORE"| PACS
    PACS <-->|"C-FIND / C-MOVE"| WS
    PACS --> WEBV
    PACS --> ROUTER
    ROUTER -->|"should be TLS or VPN"| CLOUD
    ROUTER -->|"should be TLS or VPN"| TELE
    VENDOR -.->|"remote access"| MOD
    RIS <--> PACS

    INTERNET(["Internet"]):::bad
    INTERNET -.->|"must never reach<br/>DIMSE directly"| PACS

    classDef bad fill:#fdd,stroke:#c00,color:#600;
```

**Key components**

| Component | Role | Why attackers (and defenders) care |
|---|---|---|
| **Modality** | The scanner or its acquisition console. Creates images and sends them to the archive. | Long-lived embedded computer. Often runs an old operating system and cannot be patched quickly. |
| **Modality Worklist** | Gives the modality the list of scheduled patients, so staff do not type names by hand | Holds names, IDs and procedures for everyone scheduled |
| **PACS** (Picture Archiving and Communication System) | Stores, indexes and serves images | The largest single store of imaging PHI in the hospital |
| **VNA** (Vendor Neutral Archive) | Long-term archive shared by several departments or PACS | Same as PACS, with a longer history |
| **RIS / HIS / EMR** | Orders, scheduling, reports, the wider patient record. Usually exchanges messages with HL7, not DICOM. | Links images to the full clinical record |
| **Workstation / viewer** | Where radiologists read studies | Opens files from many sources, including CDs brought by patients. Runs a DICOM parser on every one. |
| **DICOM router / gateway** | Forwards studies between sites, to the cloud, or to teleradiology | Sits on a trust boundary. A common place for a port to be opened "temporarily". |
| **Cloud PACS / teleradiology** | Off-site storage and remote reading | Data crosses the internet. Transport security and access control are now essential, not optional. |

NIST has a practice guide dedicated to this environment: SP 1800-24, *Securing Picture Archiving and Communication System (PACS)*, published in December 2020 [\[34\]][34]. It is the most detailed public reference for the defences described later in this guide.

---

## DICOM networking basics

### Associations, AE titles and presentation contexts

Two DICOM applications talk inside an **association**, which is DICOM's word for a session. The side that opens it is the **SCU** (Service Class User, the client). The side that accepts it is the **SCP** (Service Class Provider, the server).

| Concept | What it is | Security note |
|---|---|---|
| **AE title** (Application Entity title) | The name of a DICOM application, carried in a fixed 16-byte, space-padded field of the association request [\[3\]][3]. Each side sends a *calling* and a *called* AE title. | A label, sent in clear text. Anyone can type any value. |
| **Presentation context** | One proposed pairing of an abstract syntax (a SOP class) with one or more transfer syntaxes | Parsed before any image is exchanged. Parsing bugs here are reachable by any peer that can connect. |
| **A-ASSOCIATE-RQ / -AC / -RJ** | Request, accept, reject [\[3\]][3] | The accept decision is often the only gate |
| **P-DATA-TF** | Carries commands and data sets [\[3\]][3] | Plain bytes unless TLS is used |
| **A-RELEASE-RQ / -RP, A-ABORT** | Orderly close, or abort [\[3\]][3] | |
| **User Identity Negotiation** | Optional sub-item that carries a username, username and passcode, Kerberos ticket, SAML assertion or JSON Web Token [\[4\]][4] | Real authentication exists in the standard. Aplite found that most products support only AE title authorisation [\[31\]][31]. |

### The DIMSE services

| Service | What it does | Risk if exposed to an untrusted peer |
|---|---|---|
| **C-ECHO** | "Are you there?" The DICOM ping (Verification SOP class, `1.2.840.10008.1.1`) [\[9\]][9] | Confirms a DICOM service exists |
| **C-STORE** | Send an object to the peer | Unwanted or forged data written into the archive |
| **C-FIND** | Query by patient, study, series or image attributes | Bulk listing of patient names, IDs and study details |
| **C-MOVE** | Ask the server to send matching objects to a **named AE title**. The server opens a second association to that destination. | Bulk exfiltration to any destination the server knows |
| **C-GET** | Ask the server to send matching objects back **on the same association** | Bulk exfiltration with a single connection |

The standard also defines N-services (N-CREATE, N-SET, N-GET, N-ACTION, N-EVENT-REPORT, N-DELETE) for things such as printing and workflow status [\[4\]][4].

### Ports

There is no single "DICOM port". These are the registered ones:

| Port | IANA service name | Used for | Source |
|---|---|---|---|
| **104/tcp** | `acr-nema` | The well-known port for DICOM. It is a privileged port (below 1024). | [\[11\]][11] [\[3\]][3] |
| **11112/tcp** | `dicom` | The registered port that the standard recommends when the operating system does not permit access to privileged ports | [\[11\]][11] [\[3\]][3] |
| **2762/tcp** | `dicom-tls` | DICOM over TLS. The current TLS profile recommends "the registered port number 2762 dicom-tls". | [\[11\]][11] [\[6\]][6] |
| **2761/tcp** | `dicom-iscl` | DICOM over ISCL, a secure transport profile that the standard has **retired** | [\[11\]][11] [\[5\]][5] |

> [!NOTE]
> Port numbers are conventions. The standard says port numbers "shall be configurable" [\[3\]][3], and products ship with many different defaults. **A plain-text DICOM listener on port 2762 is still plain text**, and a TLS listener on 104 is still TLS. Never infer security from the port.

### An association and a C-STORE

```mermaid
sequenceDiagram
    autonumber
    participant M as Modality (SCU)<br/>AE title CT01
    participant P as PACS (SCP)<br/>AE title ARCHIVE

    M->>P: TCP connect (for example port 104 or 11112)
    M->>P: A-ASSOCIATE-RQ<br/>calling AE CT01, called AE ARCHIVE,<br/>presentation contexts: CT Image Storage + transfer syntaxes
    Note over P: Typical check: is the calling AE title<br/>(and maybe the IP) on my list?
    P-->>M: A-ASSOCIATE-AC<br/>accepted contexts and transfer syntax
    M->>P: P-DATA-TF: C-STORE-RQ (command)
    M->>P: P-DATA-TF: data set<br/>patient name, IDs, dates, pixel data
    Note over M,P: Without TLS, everything above<br/>crosses the network in clear text
    P-->>M: P-DATA-TF: C-STORE-RSP (status Success)
    M->>P: A-RELEASE-RQ
    P-->>M: A-RELEASE-RP
```

The core problem in one sentence: **in a default deployment, the PACS decides whether to trust a peer from a name the peer chose for itself.**

---

## What DCMTK is

**DCMTK** (the DICOM Toolkit) is a set of C++ libraries and command-line tools that implement large parts of the DICOM standard. It is developed by **OFFIS e.V.** in Oldenburg, Germany [\[17\]][17] [\[18\]][18].

### History, licence and users

| Fact | Detail |
|---|---|
| **Origin** | In 1993, OFFIS and Oldenburg University, supported by CERIUM (Rennes), built a DICOM implementation for a demonstration at RSNA'93. It became known as the European CTN (Central Test Node) [\[18\]][18]. |
| **Name** | The package was renamed DCMTK beginning with release 3.0 in 1996 [\[18\]][18] |
| **Licence** | A BSD-style three-clause licence for the OFFIS code. Some parts carry their own notices, for example code from the Mallinckrodt Institute of Radiology and the adapted Independent JPEG Group library [\[18\]][18]. |
| **Current release** | **3.7.1**, tagged 15 October 2026. Its data dictionary follows DICOM 2026d [\[19\]][19]. |
| **Recent releases** | 3.6.7 (April 2022), 3.6.8 (December 2023), 3.6.9 (December 2024), 3.7.0 (December 2025), 3.7.1 (October 2026), from the release tags [\[18\]][18] |
| **Crypto** | TLS and signatures rely on OpenSSL. Release 3.7.1 requires OpenSSL 1.1.1 or newer [\[18\]][18]. |
| **Who uses it** | It started as interoperability test software used at vendor demonstrations [\[18\]][18]. Today it is packaged by Linux distributions such as Debian, and its parser is embedded in other software. One example: the Orthanc DICOM server reads files through a DCMTK bridge, and has its own CVE in that code [\[24\]][24]. |

> [!TIP]
> If your product links DCMTK, or shells out to its tools, **you inherit its CVEs**. Put DCMTK in your SBOM with the exact version or git commit.

### The main tools

Tool names and options below are from the DCMTK 3.7.1 man pages [\[20\]][20].

| Tool | Purpose | Security relevance |
|---|---|---|
| `echoscu` | Verification (C-ECHO) client | Safe connectivity test. Use it against **your own** systems only. |
| `storescu` | Storage (C-STORE) client: sends files | Supports TLS and user identity options (`--user`, `--kerberos`, `--saml`, `--jwt`) |
| `storescp` | Storage (C-STORE) server: receives files | A network-facing parser. Options that run commands on reception (`--exec-on-reception`) and that sort into directories need care. See CVE-2026-5663 below. |
| `dcmsend` / `dcmrecv` | Simpler storage sender and receiver | Same exposure as above, fewer options. Check the man pages for your installed version — TLS option support has differed between these two tools across DCMTK releases. |
| `findscu` | Query (C-FIND) client | Shows how much PHI a C-FIND returns |
| `movescu` | Retrieve (C-MOVE) client | The server sends data to a third AE title |
| `getscu` | Retrieve (C-GET) client | A client that writes files chosen by the server. See CVE-2026-50003 below. |
| `dcmqrscp` | A simple image archive with query/retrieve | Its man page says it "is intended to be used in DICOM demonstrations and as a compatibility test tool". It has per-AE access rules, and several CVEs. **Not a production PACS.** |
| `wlmscpfs` | Modality worklist server backed by files | Serves patient schedules |
| `dcmdump` | Prints a DICOM file as text | First tool for inspection and for checking de-identification |
| `dcmodify` | Inserts, changes and erases attributes | Useful for de-identification exercises. Its `--no-backup` option is labelled "DANGEROUS" in the man page. |
| `dcmftest` | Tests whether a file is in Part 10 format | Quick sanity check on input |
| `dump2dcm`, `img2dcm` | Build DICOM files from a text dump or from a normal image | Create **synthetic** test data |
| `dcmconv` | Converts between encodings | Normalises input before further processing |
| `dcmcjpeg` / `dcmdjpeg` | JPEG compression and decompression | Image codecs are a classic source of memory-safety bugs |
| `dcmsign` | Creates and verifies DICOM digital signatures | Integrity and origin protection for objects |
| `dcm2json`, `dcm2xml` | Convert to JSON or XML | Handy for scripts that check attributes |
| `dcmtk` | New in 3.7.1: a proxy that runs the other tools, for example `dcmtk dcmdump file.dcm` [\[19\]][19] | Convenience only |

---

## Threat model

```mermaid
quadrantChart
    title Imaging threats in 2026, author's qualitative assessment
    x-axis "Less likely" --> "More likely"
    y-axis "Lower impact" --> "Higher impact"
    quadrant-1 "Fix first"
    quadrant-2 "Rare but severe"
    quadrant-3 "Watch"
    quadrant-4 "Common hygiene"
    "Internet-exposed PACS": [0.86, 0.84]
    "AE title as only control": [0.82, 0.66]
    "Plaintext PHI on the wire": [0.66, 0.58]
    "Parser bug in a toolkit": [0.52, 0.68]
    "Ransomware on a flat network": [0.70, 0.94]
    "Legacy modality OS": [0.62, 0.79]
    "Weak de-identification": [0.74, 0.34]
    "Polyglot DICOM file": [0.24, 0.58]
    "Image tampering": [0.14, 0.93]
```

> The chart is my own qualitative judgement, to show priorities. It is not measured data.

### Threat actors

| Actor | Goal | Typical way in | Evidence |
|---|---|---|---|
| **Opportunistic data collectors** | Bulk patient data | Imaging servers left reachable from the internet | Greenbone [\[29\]][29], ProPublica [\[30\]][30], Aplite [\[31\]][31] |
| **Ransomware operators** | Payment through disruption | Phishing or an exposed service, then spread across a flat network | WannaCry affected at least 81 of 236 NHS trusts in England [\[36\]][36] |
| **Insiders** | Curiosity, sale of records, grudges | Legitimate access with no per-user audit trail | The reason audit profiles exist [\[16\]][16] |
| **Targeted attackers** | A specific person or institution | Access inside the hospital network, then interception or tampering | Shown as feasible by the CT-GAN study [\[32\]][32] |
| **The supply chain** | Not an attacker, but a path | A vulnerable library or a remote-support channel | DCMTK advisories from CISA [\[25\]][25] [\[26\]][26] |
| **Well-meaning staff** | Getting work done | A port opened for a vendor, a test server never removed, a "de-identified" dataset shared too early | In my assessment, the most common root cause |

---

## Attack classes

This section is **conceptual**. It explains what each class is, why it works, what has been published, and how it is stopped. It does not explain how to carry anything out.

### Concept: internet-exposed PACS and unauthenticated DIMSE

**What it is.** A DICOM service that anyone on the internet can open an association with.

**Why it works.** Nothing in a default DIMSE setup asks the peer to prove who it is. If the port is reachable, C-FIND lists patients and C-MOVE or C-GET returns studies.

**Real-world reporting.**

| Who and when | What they reported |
|---|---|
| **Greenbone Networks**, September and November 2019 | First report: about 24 million studies and 737 million related images, across 52 countries. Review 60 days later: **35 million studies and 1.19 billion images** [\[29\]][29]. |
| **ProPublica**, September 2019 | 187 servers in the US "unprotected by passwords or basic security precautions", covering more than 5 million patients in the US [\[30\]][30] |
| **Aplite** (Black Hat Europe 2023) | **3,806** DICOM servers on the internet in **111** countries, over 73% hosted in the cloud or exposed via DSL. Records of over 59 million patients accessible. "Less than 1% of DICOM servers on the internet use effective authorization" [\[31\]][31]. |

**The defence.** Do not publish DIMSE to the internet. Put remote sites and teleradiology behind a VPN or mutual TLS. Find your own exposure by reviewing **your own** firewall rules and cloud security groups.

### Concept: the AE title used as "authentication"

**What it is.** A server that accepts or refuses peers based only on the calling AE title.

**Why it works.** The AE title is a 16-byte, space-padded field in the association request [\[3\]][3]. It is chosen by the client and sent in clear text. It identifies a configuration entry. It does not prove anything. In the lab below, the DCMTK test receiver accepts a peer whatever names it uses, which is easy to check on your own machine.

```mermaid
sequenceDiagram
    autonumber
    participant X as Unknown device
    participant P as PACS with an AE title list
    participant T as PACS with mutual TLS

    rect rgb(255,235,235)
    Note over X,P: AE title as the only check
    X->>P: A-ASSOCIATE-RQ, calling AE title copied<br/>from a workstation label or a network capture
    P-->>X: A-ASSOCIATE-AC (the name is on the list)
    end

    rect rgb(235,255,235)
    Note over X,T: Certificate first, AE title second
    X->>T: TLS handshake without a certificate<br/>issued by the hospital CA
    T--xX: Handshake fails. No DICOM bytes are parsed.
    end
```

**Real-world reporting.** Aplite notes that most DICOM products "do not support association-level authorization", only AE title authorisation, and recommends that vendors implement user identity negotiation [\[31\]][31].

**The defence.** Treat the AE title as a routing label. Add a real control underneath it: mutual TLS, plus an allow list that pairs AE title **and** IP address, plus user identity negotiation where products support it [\[4\]][4].

### Concept: plaintext transport and PHI leakage

**What it is.** DIMSE traffic with no TLS.

**Why it works.** The data set travels as it is. Anyone on the path, such as a compromised switch, a mirrored port, or a rogue device on the same VLAN, can read names, IDs, dates and images, and can alter them in transit.

**Real-world reporting.** The CT-GAN authors "intercepted and manipulated CT scans in an active hospital network with a covert penetration test" [\[32\]][32]. In the lab below, a single `grep` on a capture of your own traffic shows the patient name.

**The defence.** TLS with certificates on both sides (see [TLS in DCMTK](#tls-in-dcmtk)), or at minimum an encrypted tunnel between sites.

### Concept: malicious and polyglot DICOM files

**What it is.** A file that is a valid DICOM file **and** a valid file of another type at the same time.

**Why it works.** The first 128 bytes of a Part 10 file are a free-form preamble. The standard allows any content there so that dual-format files are possible, for example TIFF and DICOM together for whole-slide imaging [\[2\]][2] [\[28\]][28]. In 2019 Markel Picado Ortiz of Cylera Labs showed that the preamble can also hold an executable header, so one file can be both a viewable image and a program (**CVE-2019-11687**) [\[27\]][27] [\[28\]][28].

```mermaid
flowchart LR
    P["Preamble<br/>128 bytes<br/>free-form"]:::warn --> D["Prefix<br/>DICM"] --> M["File Meta<br/>Information"] --> S["Data Set<br/>attributes + pixels"]
    P -.->|"another format's header<br/>can live here"| OTHER["A second file type<br/>(TIFF by design,<br/>executables by abuse)"]:::bad
    classDef warn fill:#ffe9c4,stroke:#c80,color:#630;
    classDef bad fill:#fdd,stroke:#c00,color:#600;
```

**Keep it in proportion.** NVD states that "to exploit this vulnerability, someone must execute the maliciously crafted file" [\[28\]][28]. Opening it in a viewer does not run it. The DICOM committee adds that the network protocol "does not transmit a preamble and is not subject to this vulnerability" [\[13\]][13].

**The defence**, from the DICOM committee's own FAQ [\[14\]][14] [\[13\]][13]:

- Scan DICOM media files with anti-malware tools. Do not exclude `.dcm` files or imaging folders.
- Never give DICOM files an executable extension. Disable file execution on systems that import CDs and DVDs.
- On import, check the preamble. It should be all zero bytes or a known safe value such as a TIFF header. Clear anything else.

### Concept: parser and memory-safety bugs in DICOM toolkits

**What it is.** A crafted file or network message makes the parser read or write outside its buffers, recurse until the stack is exhausted, or write a file where it should not.

**Why it works.** DICOM is a large binary format with nested sequences, many length fields, and embedded image codecs. Toolkits are mostly C and C++. Every length field and every codec is a place to make a mistake.

**Real-world reporting: DCMTK's own record.** I queried NVD for the keyword `dcmtk` on 9 December 2026. It returned 41 CVE records (40 for DCMTK itself and 1 for Orthanc's DCMTK bridge) [\[24\]][24]. This is **not** a complete count. For example, four of the five CVEs in CISA's 2026 advisory [\[26\]][26] did not match the keyword.

```mermaid
pie showData
    title DCMTK-related CVE records in NVD by weakness class (41 records, keyword search, 9 Dec 2026)
    "Memory corruption / out-of-bounds" : 21
    "NULL pointer dereference" : 6
    "Uncontrolled recursion" : 5
    "Path traversal" : 3
    "Memory leak / resource release" : 3
    "Command injection" : 1
    "Other" : 2
```

```mermaid
xychart-beta
    title "The same 41 NVD records, by year in the CVE ID"
    x-axis ["2013", "2015", "2019", "2020", "2021", "2022", "2024", "2025", "2026"]
    y-axis "CVE records" 0 --> 16
    bar [1, 1, 1, 1, 4, 5, 6, 7, 15]
```

> More CVEs in 2025 and 2026 does not have to mean the code got worse. My reading is that more people are looking, and the maintainers are fixing what is found. The 3.7.1 announcement lists about 90 issue-tracker entries addressed in that release alone [\[19\]][19].

**Selected DCMTK CVEs.** Descriptions and affected versions are from NVD [\[24\]][24]. "Fixed in" is the version NVD or CISA names. Where they name only a commit, it is the first release tag that contains that commit in the DCMTK git history [\[18\]][18].

| CVE | Component | Type | Affected (per NVD) | Fixed in |
|---|---|---|---|---|
| [CVE-2019-1010228](https://nvd.nist.gov/vuln/detail/CVE-2019-1010228) | RLE decoder (`DcmRLEDecoder::decompress`) | Buffer overflow from a crafted file | 3.6.3 and below | 3.6.4 |
| [CVE-2022-2119](https://nvd.nist.gov/vuln/detail/CVE-2022-2119), [CVE-2022-2120](https://nvd.nist.gov/vuln/detail/CVE-2022-2120) | Storage SCP and SCU | Path traversal: files written to arbitrary directories | Before 3.6.7 | 3.6.7 (CISA ICSMA-22-174-01 [\[25\]][25]) |
| [CVE-2022-2121](https://nvd.nist.gov/vuln/detail/CVE-2022-2121) | File processing | NULL pointer dereference (denial of service) | Before 3.6.7 | 3.6.7 [\[25\]][25] |
| [CVE-2021-41687](https://nvd.nist.gov/vuln/detail/CVE-2021-41687) to [CVE-2021-41690](https://nvd.nist.gov/vuln/detail/CVE-2021-41690) | `dcmqrdb` (the `dcmqrscp` database) | Memory leaks, double free, bad copy (denial of service) | Through 3.6.6 | 3.6.7 |
| [CVE-2024-28130](https://nvd.nist.gov/vuln/detail/CVE-2024-28130) | `dcmpstat` (`DVPSSoftcopyVOI_PList::createFromImage`) | Incorrect type conversion from a malformed file | 3.6.8 | 3.6.9 |
| [CVE-2024-27628](https://nvd.nist.gov/vuln/detail/CVE-2024-27628) | Enhanced CT (`EctEnhancedCT`) | Buffer overflow | 3.6.8 | 3.6.9 |
| [CVE-2024-34508](https://nvd.nist.gov/vuln/detail/CVE-2024-34508), [CVE-2024-34509](https://nvd.nist.gov/vuln/detail/CVE-2024-34509) | `dcmnet`, `dcmdata` | Segmentation fault from an invalid DIMSE message | Before 3.6.9 | 3.6.9 |
| [CVE-2024-47796](https://nvd.nist.gov/vuln/detail/CVE-2024-47796), [CVE-2024-52333](https://nvd.nist.gov/vuln/detail/CVE-2024-52333) | Image rendering (`nowindow`, `determineMinMax`) | Out-of-bounds write from a crafted file | 3.6.8 (NVD). The fix commits are dated January 2025, after the 3.6.9 tag, so treat 3.6.9 as affected too. | 3.7.0 |
| [CVE-2025-2357](https://nvd.nist.gov/vuln/detail/CVE-2025-2357) | `dcmjpls` JPEG-LS decoder | Memory corruption | 3.6.9 | 3.7.0 |
| [CVE-2025-9732](https://nvd.nist.gov/vuln/detail/CVE-2025-9732) | `dcmimage` colour pixel handling (`dcm2img`) | Memory corruption | Up to 3.6.9 | 3.7.0 |
| [CVE-2025-14607](https://nvd.nist.gov/vuln/detail/CVE-2025-14607) | `dcmdata` (`DcmByteString::makeDicomByteString`) | Memory corruption | Up to 3.6.9 | 3.7.0 |
| [CVE-2026-5663](https://nvd.nist.gov/vuln/detail/CVE-2026-5663) | `storescp` (`executeOnReception`, `executeOnEndOfStudy`) | OS command injection | Up to 3.7.0 | 3.7.1 |
| [CVE-2026-50003](https://nvd.nist.gov/vuln/detail/CVE-2026-50003) | C-GET client in bit-preserving mode | Path traversal: a malicious **server** makes the client write outside its output directory | 3.7.0 and earlier (CISA ICSMA-26-181-01 [\[26\]][26]) | 3.7.1 |
| [CVE-2026-44031](https://nvd.nist.gov/vuln/detail/CVE-2026-44031) | `dcmdata` (`DcmSequenceOfItems::read`, `DcmItem::read`) | Uncontrolled recursion from deeply nested sequences. NVD notes the data set "is parsed before any authentication takes place". | 3.7.0 | 3.7.1, which adds a nesting limit of 64 levels by default [\[19\]][19] |
| [CVE-2026-10194](https://nvd.nist.gov/vuln/detail/CVE-2026-10194) | `dcmqrscp` (`deleteOldestImages`) | Heap-based buffer overflow | 3.7.0 | 3.7.1 |
| [CVE-2026-97059](https://nvd.nist.gov/vuln/detail/CVE-2026-97059) | `dcmfg` (`ConcatenationLoader`) | Heap over-read | Through 3.7.0 | 3.7.1 |
| [CVE-2026-133167](https://nvd.nist.gov/vuln/detail/CVE-2026-133167), [CVE-2026-133168](https://nvd.nist.gov/vuln/detail/CVE-2026-133168) | `dcmjpeg` true-lossless encoder | Integer overflow leading to out-of-bounds read, and heap buffer overflow | Up to and including 3.7.1 | **Git only** (commits from November 2026). No tagged release contains the fix at the time of writing. |

Downstream example: [CVE-2026-10528](https://nvd.nist.gov/vuln/detail/CVE-2026-10528) is a stack-based buffer overflow in the Orthanc DICOM server's DCMTK parsing bridge, up to Orthanc 1.12.11 [\[24\]][24].

> [!CAUTION]
> Read the last DCMTK row again. **The newest release is not always fully patched.** If you ship DCMTK, track its git history and issue tracker [\[22\]][22], not just release announcements.

**The defence.** Patch quickly, isolate the parser, and never let unauthenticated peers reach it. See [Developer guidance](#developer-guidance).

### Concept: image tampering and integrity attacks

**What it is.** Changing what an image shows, so that a diagnosis changes.

**Why it works.** A DICOM object has no integrity protection unless someone adds a digital signature. If an attacker can write to the archive, or sit between a scanner and the archive on a plain-text link, the altered image looks as authentic as the original.

**Real-world reporting.** In *CT-GAN* (USENIX Security 2019), Mirsky and colleagues used a generative network to add or remove evidence of lung cancer in CT scans. They report that "three expert radiologists and a state-of-the-art deep learning AI are highly susceptible to the attack" [\[32\]][32]. Aplite's 2023 work points out the simpler route: an exposed server that accepts C-STORE lets an outsider overwrite or add to existing studies [\[31\]][31].

**The defence.** Encrypt and authenticate the transport, restrict who may store, keep audit logs, and use digital signatures where your products support them. See [Digital signatures and audit logging](#digital-signatures-and-audit-logging).

### Concept: weak de-identification

**What it is.** A dataset that is called "anonymised" but still identifies people.

**Why it works.** Identity is spread across a DICOM object in several places:

| Where identity hides | Example | Why simple scripts miss it |
|---|---|---|
| **Obvious header tags** | Patient's Name `(0010,0010)`, Patient ID `(0010,0020)` | They do not. This is the part everyone does. |
| **Nested sequences** | A second and third Patient ID inside a sequence | Editing only the top level leaves them in place. The lab shows this. |
| **Private tags** | Vendor elements in odd-numbered groups | Their meaning is not in the public dictionary. The public test file used in the lab has 179 of them. |
| **Burned-in pixels** | Name and date drawn into the image, common in ultrasound and screenshots | They are pixels, not attributes. The standard notes that ultrasound images "routinely" have burned-in annotation [\[8\]][8]. |
| **UIDs, dates and device data** | Study Instance UID, study date, station name, serial numbers | They link a "clean" file back to the original system or to other releases |
| **The anatomy itself** | A head MRI or CT can be rendered as a face | A 2019 study in the *New England Journal of Medicine* reported identifying "anonymous" MRI research participants with face-recognition software [\[33\]][33] |

**The defence.** Use the profile the standard defines for this. See [De-identification per PS3.15 Annex E](#de-identification-per-ps315-annex-e).

### Concept: vulnerable and legacy modalities

**What it is.** Scanners and consoles that run old operating systems and old DICOM stacks for many years.

**Why it works.** This part is my assessment, not a measurement. A scanner stays in service for many years. Its software is part of a regulated medical device, so the hospital usually cannot patch the operating system by itself. The device still has to accept network connections to do its job.

**Real-world reporting.**

- Palo Alto Networks Unit 42 (2020): "83% of medical imaging devices are running on unsupported operating systems" [\[35\]][35].
- UK National Audit Office on WannaCry (2017): "at least 81 out of 236 trusts across England were affected", and "infected organisations had unpatched, or unsupported Windows operating systems" [\[36\]][36].
- CISA publishes ICS Medical Advisories for imaging products and for the libraries inside them, including DCMTK in 2022 and 2026 [\[25\]][25] [\[26\]][26].

**The defence.** You often cannot fix the device, so you fix the network around it: segmentation, strict allow lists, and monitoring. For new purchases, ask for a software bill of materials. US law now requires makers of "cyber devices" to provide one to the FDA [\[41\]][41].

---

## Defences

### Attack class to defence map

| Attack class | Primary defence | Supporting defences |
|---|---|---|
| Internet-exposed PACS | **No DIMSE on the internet.** VPN or mutual TLS for remote sites. | Regular review of your own firewall and cloud rules. Monitoring for new listeners. |
| AE title as "authentication" | **Mutual TLS** with certificates from a CA you control | AE title + IP allow lists. User identity negotiation [\[4\]][4]. |
| Plaintext transport | **TLS** using the current PS3.15 profile [\[6\]][6] | Encrypted tunnels between sites. Segmentation. |
| Polyglot / malicious files | **Scan and check on import**, clear unknown preambles [\[14\]][14] | No execution on import stations. Open media in a sandbox. |
| Parser and memory-safety bugs | **Patch fast**, track upstream commits | Least privilege, sandboxing, input limits, no unauthenticated peers |
| Image tampering | **Authenticated transport** and restricted C-STORE | Digital signatures [\[5\]][5]. Audit logs [\[16\]][16]. |
| Weak de-identification | **PS3.15 Annex E profile** with the right options [\[8\]][8] | Pixel review, private tag policy, UID remapping, expert review |
| Legacy modalities | **Network segmentation** and per-device allow lists | SBOMs, vendor patch commitments in contracts, monitoring |

### TLS in DCMTK

**The standard.** PS3.15 Annex B defines the *secure transport connection profiles* [\[5\]][5].

| Profile (PS3.15) | Status in the current standard | What it asks for |
|---|---|---|
| **B.12 BCP 195 RFC 8996, 9325 TLS** | Current | "Servers and clients shall support TLS 1.2 and may support TLS 1.3" [\[6\]][6] |
| **B.13 Modified BCP 195 RFC 8996, 9325 TLS** | Current | Servers support both TLS 1.2 and TLS 1.3. Clients support at least one of them [\[7\]][7]. |
| B.9 BCP 195 TLS, B.10 Non-Downgrading BCP 195 TLS, B.11 Extended BCP 195 TLS | Retired | Earlier BCP 195 based profiles [\[5\]][5] |
| B.1 Basic TLS, B.3 AES TLS, B.2 ISCL | Retired | The original profiles [\[5\]][5] |

**Build options.** DCMTK's TLS support comes from OpenSSL. When building from source with CMake, the option is `DCMTK_WITH_OPENSSL`. If OpenSSL is not found, the build switches the option off and TLS support is simply absent [\[18\]][18]. Check any binary before you rely on it:

```bash
storescp --version        # a TLS-capable build lists OpenSSL under "External libraries used"
storescp --list-profiles  # prints the TLS profiles this build supports
```

**The relevant flags.** These are shared by the network tools (`storescp`, `storescu`, `echoscu`, `findscu`, `movescu`, `getscu`, `dcmqrscp` and others) [\[20\]][20].

| Flag | Meaning |
|---|---|
| `+tls`, `--enable-tls <key file> <cert file>` | "use authenticated secure TLS connection" with this private key and certificate |
| `+tla`, `--anonymous-tls` (clients) | "use secure TLS connection without certificate". The client is encrypted but not authenticated. |
| `+cf`, `--add-cert-file <file>` | Add a trusted CA certificate |
| `+cd`, `--add-cert-dir <dir>` | Add a directory of trusted certificates |
| `+crl`, `--add-crl-file <file>` | Add a certificate revocation list |
| `-rc`, `--require-peer-cert` | "verify peer certificate, fail if absent". **This is the default.** |
| `-vc`, `--verify-peer-cert` | Verify the peer certificate only if one is presented |
| `-ic`, `--ignore-peer-cert` | "don't verify peer certificate". Avoid outside a lab. |
| `+pg`, `--profile-8996` | BCP 195 RFC 8996 TLS Profile. **This is the default.** |
| `+pm`, `--profile-8996-mod` | Modified BCP 195 RFC 8996 TLS Profile |
| `+px`, `+py`, `+pz`, `+pb`, `+pa` | Older profiles, each marked "(retired)" in the man page |
| `+pn`, `--profile-null` | "Authenticated unencrypted communication (retired, was used in IHE ATNA)". **No confidentiality.** |
| `+ph`, `--list-profiles` and `+cc`, `--list-ciphers` | Show what this build supports |

✅ **Do**

- Use certificates on **both** sides, issued by a CA you control. The DCMTK default already requires a peer certificate.
- Stay on the default profile unless a peer cannot support it.
- Give each device its own key. Protect private keys with file permissions.
- Plan certificate renewal before you roll out. An expired certificate is a tempting reason to disable TLS "temporarily".

❌ **Don't**

- Don't use `--ignore-peer-cert` or `--profile-null` in production.
- Don't select a retired profile to make an old device connect without recording it as a risk.
- Don't assume a product uses TLS because it listens on 2762.

### AE allow lists and network segmentation

AE title checks are weak alone, but useful as one layer. DCMTK's own archive tool shows the model: in the `dcmqrscp` configuration, each local AE title lists the peers allowed to talk to it as host name, AE title and port, and "peers attempting to associate with a local AE will be refused if they are not explicitly or implicitly mentioned" [\[21\]][21]. The same file allows the keyword `ANY`, which removes the check.

The stronger control is the network. The layout below is my simplified sketch of a segmented imaging network. For a full reference design, see NIST SP 1800-24 [\[34\]][34].

```mermaid
flowchart TB
    INTERNET(["Internet"]):::bad
    subgraph DMZ["DMZ"]
        VPN["VPN / TLS gateway<br/>for teleradiology and cloud"]
        WEBP["Reverse proxy for<br/>the web viewer (HTTPS)"]
    end
    subgraph CLIN["Clinical user VLAN"]
        WS["Reading workstations"]
    end
    subgraph IMG["Imaging server VLAN"]
        PACS[("PACS / VNA")]
        ROUTER["DICOM router"]
        LOG["Audit log collector"]
    end
    subgraph MODV["Modality VLANs (one per room or vendor)"]
        CT["CT"]
        MR["MR"]
        US["Ultrasound"]
    end
    subgraph MGMT["Vendor support VLAN"]
        JUMP["Jump host<br/>logged, time-limited"]
    end

    INTERNET -->|"443 only"| WEBP
    INTERNET -->|"VPN only"| VPN
    INTERNET x--x|"no DIMSE, ever"| PACS
    WEBP --> PACS
    VPN --> ROUTER
    ROUTER --> PACS
    WS -->|"DICOM over TLS"| PACS
    CT -->|"C-STORE to PACS only"| PACS
    MR -->|"C-STORE to PACS only"| PACS
    US -->|"C-STORE to PACS only"| PACS
    JUMP -.->|"named device, approved window"| CT
    PACS -.-> LOG
    ROUTER -.-> LOG

    classDef bad fill:#fdd,stroke:#c00,color:#600;
```

Rules that matter most:

1. **Default deny between VLANs.** A modality needs to reach the worklist and the PACS. It does not need to reach other modalities, the office network, or the internet.
2. **Pin the flows.** Allow a named source address to a named destination and port. This turns "AE title + IP" into something an attacker cannot change by typing.
3. **One way in for vendors.** A jump host with logging, instead of a permanent tunnel to the scanner.
4. **No DIMSE across the perimeter.** Teleradiology and cloud go through the gateway.

### De-identification per PS3.15 Annex E

The standard defines the **Basic Application Level Confidentiality Profile** and a set of options that tighten or relax it [\[8\]][8].

| Option (PS3.15 E.3) | Effect |
|---|---|
| **Clean Pixel Data** | Remove identifying information burned into the pixels |
| **Clean Recognizable Visual Features** | Deal with images where the anatomy itself identifies the person, such as a face |
| **Clean Graphics** | Clean overlays and graphic annotations |
| **Clean Structured Content** | Clean structured reports and content sequences |
| **Clean Descriptors** | Clean free-text descriptions |
| **Retain Longitudinal Temporal Information** (full dates or modified dates) | Keep dates, exactly or shifted, when the research needs timing |
| **Retain Patient Characteristics** | Keep attributes such as age and sex when the research needs them |
| **Retain Device Identity** | Keep device identifiers |
| **Retain UIDs** | Keep the original UIDs |
| **Retain Safe Private** | Keep private attributes known to be safe |
| **Retain Institution Identity** | Keep institution information |

Two attributes record what was done: **Patient Identity Removed** `(0012,0062)` and **De-identification Method** `(0012,0063)` [\[8\]][8]. When pixel data has been cleaned, the profile says Burned In Annotation `(0028,0301)` "shall be added to the Data Set with a Value of NO" [\[8\]][8].

**What DCMTK can and cannot do here.** The 3.7.1 tool list has no dedicated de-identification tool [\[20\]][20]. `dcmodify` is a general attribute editor.

| `dcmodify` can | `dcmodify` cannot |
|---|---|
| Modify or insert a value at a tag path (`-m`, `-i`) | Apply the Annex E attribute table for you. You must supply every tag and action. |
| Change or erase **every** occurrence of a tag, including inside sequences (`-ma`, `-ea`) | Find or remove text burned into pixels |
| "erase ALL private data from file" (`-ep`) | Tell safe private tags from unsafe ones |
| Generate new study, series and instance UIDs (`-gst`, `-gse`, `-gin`) | Keep UIDs **consistent** across files. In my test, two files from one study came out with two different Study Instance UIDs. It keeps no mapping between old and new UIDs. |
| Process many files in one call | Shift dates consistently, clean free text or structured reports, or remove faces |

> [!TIP]
> Use `dcmodify` to **learn** what de-identification involves. For real releases, use a tool that implements the Annex E profile and options, state which options you applied in `(0012,0063)`, and have a person review a sample of the output, pixels included.

### Digital signatures and audit logging

**Digital signatures.** PS3.15 Annex C defines four profiles: Base RSA, Creator RSA, Authorization RSA and Structured Report RSA [\[5\]][5]. DCMTK implements them in `dcmsign`, which can verify all signatures in a file, create a signature in the main data set or in a sequence item, and remove signatures. Its options include `--sign <key file> <cert file>` and one switch per profile (`--profile-base`, `--profile-creator`, `--profile-auth`, `--profile-sr`) [\[20\]][20].

| A signature gives you | A signature does not give you |
|---|---|
| Evidence that the signed attributes have not changed | Confidentiality. The object is still readable. |
| Evidence of who signed, if you trust the certificate | Protection for attributes that were not included in the signature |
| A way to detect tampering after the fact | A guarantee that the image was correct **before** it was signed |

**Audit logging.** You cannot investigate what you did not record.

- IHE's **ATNA** (Audit Trail and Node Authentication) profile "specifies the foundational elements needed by all forms of secure systems: node authentication, user authentication, event logging (audit), and telecommunications encryption" [\[16\]][16].
- DICOM PS3.15 defines the matching **Audit Trail Message Format Profile** (Annex A.5) [\[5\]][5].
- DCMTK's command-line tools write operational logs through its logging options (`--log-level`, `--log-config`) [\[20\]][20]. If you build a product on DCMTK, **audit events are your application's job**: who queried, who retrieved, who exported, from where, and when.

### Patch management, SBOMs and monitoring

| Practice | What to do | Why |
|---|---|---|
| **Inventory** | List every device and application that speaks DICOM, with its AE title, address, software version and embedded toolkits | You cannot patch or segment what you do not know about |
| **SBOM** | Ask vendors for a software bill of materials. US law requires makers of "cyber devices" to give the FDA one, "including commercial, open-source, and off-the-shelf software components" [\[41\]][41]. | Tells you within minutes whether a new DCMTK CVE affects a product |
| **Advisory tracking** | Follow CISA ICS Medical Advisories [\[25\]][25] [\[26\]][26], NVD [\[24\]][24], and the upstream tracker of each toolkit [\[22\]][22] | An advisory can arrive before a tagged release that fixes it |
| **Compensating controls** | When a device cannot be patched, tighten its network rules and watch it more closely | The only option for many modalities |
| **Monitoring** | Alert on new DICOM peers, on associations from unexpected addresses, on unusually large C-FIND or C-MOVE activity, and on any DICOM traffic crossing the perimeter | These are the signs of the attack classes above |

---

## Developer guidance

For people building applications on DCMTK.

### Validate input before and after parsing

- **Treat every DICOM object as untrusted**, including ones from "internal" modalities and ones your own archive stored last year.
- **Set limits**: maximum file size, maximum image dimensions and frame counts, maximum PDU size, timeouts, and maximum concurrent associations.
- **Keep the nesting limit.** DCMTK 3.7.1 added a limit on sequence nesting depth, 64 levels by default, to prevent stack overflows. It can be changed at compile time (`DCMTK_MAX_SEQUENCE_NESTING`) and at run time [\[19\]][19]. Do not raise it without a reason.
- **Never build file paths or shell commands from attribute values.** Patient names, UIDs and AE titles are attacker-controlled strings. DCMTK's own path traversal and command injection CVEs (CVE-2022-2119, CVE-2026-50003, CVE-2026-5663) show what happens when names supplied by the other side end up in paths or commands [\[24\]][24].
- **Check the preamble on import** and clear anything that is not zero bytes or a known safe header [\[14\]][14].
- **Know your build flags.** For example, NVD notes that Huffman table values in the bundled JPEG library are range-checked only when DCMTK is built with `DCMTK_ENABLE_STRICT_HUFFMAN_TABLE_CHECK`, which is off by default [\[24\]][24].

### Keep the library updated

- Pin an exact version or commit, record it in your SBOM, and **rebuild when upstream fixes land**.
- Watch the git history and issue tracker [\[22\]][22]. CISA's 2026 advisory pointed users to a development snapshot because no fixed release existed yet [\[26\]][26].
- Do not assume your distribution is current. Debian 13 installed DCMTK 3.6.9 in my lab image, two releases behind 3.7.1.
- Have a path to ship a library update to the field in days, not at the next annual release.

### Least privilege and sandboxing

```mermaid
flowchart LR
    NET(["Untrusted input<br/>network peer or file"]) --> RX
    subgraph SANDBOX["Sandbox: unprivileged user, no shell, read-only filesystem,<br/>no outbound network, memory and CPU limits"]
        RX["Receiver / parser<br/>(DCMTK code)"]
    end
    RX -->|"validated objects only,<br/>through a narrow interface"| CORE["Application core<br/>database, business logic"]
    CORE --> STORE[("Archive storage")]
    RX -.-> CRASH["A crash or exploit<br/>stays inside the sandbox"]:::warn
    classDef warn fill:#ffe9c4,stroke:#c80,color:#630;
```

- **Run the parser as an unprivileged user.** Never as root or SYSTEM. The lab image below creates a non-root user for this reason.
- **Separate parsing from everything valuable.** The process that touches untrusted bytes should not hold database credentials or signing keys.
- **Contain it**: a container or VM with a read-only root filesystem, a dedicated writable spool directory, no outbound network, and resource limits.
- **Compile with hardening**: stack protection, fortified sources, position-independent code, full RELRO. Use your compiler's and platform's standard flags.
- **Require mutual TLS before parsing** wherever you can. A peer that fails the handshake never reaches the DICOM parser.

### Fuzz your own builds

Fuzzing means feeding a program large numbers of automatically mutated inputs and watching for crashes. It is a common way to find the kind of bugs listed above.

✅ **Do**

- Fuzz **your own** binaries, on **your own** machine or CI, with no network access to anything else.
- Build with sanitizers (address and undefined-behaviour sanitizers) so that memory errors stop the program at the faulty line.
- Aim at the functions that take untrusted bytes: file loading, data set reading, each image codec you enable, and your association handling.
- Seed with **public or synthetic** DICOM files only.
- Report what you find upstream, privately first. See [responsible disclosure](#responsible-disclosure).

❌ **Don't**

- Don't point a fuzzer, or any malformed traffic, at a hospital system, a vendor demo server, or anything else you do not own. A crash in a real PACS is a patient safety event.
- Don't publish crashing inputs before the maintainers have shipped a fix.

---

## Compliance in India and globally

> [!NOTE]
> This is a technical summary, not legal advice. Laws change, and the Indian framework is in the middle of a transition. Check the current text.

### The comparison

| | **HIPAA** (US) | **DPDP Act 2023** (India) | **IT Act 2000 and CERT-In** (India) | **ABDM** (India) | **GDPR** (EU) |
|---|---|---|---|---|---|
| **What it is** | Federal rules for health information held by covered entities and their business associates | India's general personal data protection law, Act No. 22 of 2023 [\[43\]][43] | The older IT law, plus CERT-In's 2022 cyber security directions [\[46\]][46] [\[47\]][47] | The national digital health mission run by the National Health Authority, launched 27 September 2021 [\[49\]][49] | The EU's general data protection regulation [\[51\]][51] |
| **Health data** | "Protected health information" is the core subject | No separate "sensitive" category. All digital personal data is covered. | Section 43A covers "sensitive personal data or information", a category defined by rules made under the Act [\[46\]][46]. | Health records shared with consent through the Health Information Exchange and Consent Manager [\[49\]][49] | "Data concerning health" is a special category. Processing is prohibited unless an exception applies (Art. 9) [\[51\]][51]. |
| **Security duty** | Technical safeguards in 45 CFR 164.312: access control, audit controls, integrity, person or entity authentication, transmission security [\[37\]][37] | Section 8(5): protect personal data "by taking reasonable security safeguards to prevent personal data breach" [\[43\]][43] | Section 43A: "reasonable security practices and procedures" [\[46\]][46]. CERT-In: keep ICT system logs for a rolling 180 days [\[47\]][47]. | The Health Data Management Policy, finalised in December 2020 [\[50\]][50] | Covered by the regulation's security and accountability articles |
| **Encryption** | "Encryption (Addressable)" under both access control and transmission security [\[37\]][37] | The 2025 Rules list security measures under Rule 6 [\[44\]][44] | Not covered here | Not covered here | Not covered here |
| **Breach notice** | To individuals "without unreasonable delay and in no case later than 60 calendar days" [\[39\]][39]. Extra steps for breaches involving 500 or more individuals [\[39\]][39]. | Section 8(6): notify the Data Protection Board and each affected person [\[43\]][43]. Rule 7: to the Board without delay, with details within 72 hours [\[44\]][44]. | Report listed cyber incidents to CERT-In "within 6 hours of noticing" [\[47\]][47] | Not covered here | To the authority "not later than 72 hours after having become aware of it", where feasible (Art. 33) [\[51\]][51] |
| **Penalty examples** | Not covered here | Up to ₹250 crore for failing to take reasonable security safeguards. Up to ₹200 crore for failing to give notice of a breach [\[43\]][43]. | Section 66: up to three years' imprisonment, a fine up to ₹5 lakh, or both, for dishonestly or fraudulently doing an act listed in section 43 [\[46\]][46] | Not covered here | Not covered here |
| **De-identification** | Two methods in 45 CFR 164.514: expert determination, or "safe harbor" removal of listed identifiers [\[38\]][38] | Not covered here | Not covered here | Not covered here | Not covered here |

### Notes that matter for imaging

**HIPAA.**

- The safe harbor list includes "device identifiers and serial numbers", "full face photographic images and any comparable images", and "any other unique identifying number, characteristic, or code" [\[38\]][38]. In DICOM terms, think of station names and serial numbers, head scans that can be rendered as faces, and UIDs.
- Encryption is marked "(Addressable)" [\[37\]][37]. That is a defined term in the rule, not a synonym for optional: [45 CFR 164.306](https://www.ecfr.gov/current/title-45/section-164.306) says implementation specifications are "required or addressable". Read that section before deciding to leave encryption out.
- HHS published a proposed rule to strengthen the Security Rule on 6 January 2025 [\[40\]][40]. I found no final rule for it in the Federal Register as of December 2026. Treat it as a direction of travel, and check its status.

**India: the DPDP transition.**

- The DPDP Act received assent on 11 August 2023 [\[43\]][43]. The Digital Personal Data Protection Rules, 2025 were notified as G.S.R. 846(E), dated 13 November 2025 [\[44\]][44].
- Commencement is phased by notification G.S.R. 843(E) [\[45\]][45]. Definitions and the Data Protection Board provisions came into force on publication. **Most of sections 3 to 17, including the section 8 security and breach duties, come into force eighteen months after publication**, which is around May 2027.
- The same eighteen-month clause brings in section 44(2), which **omits section 43A of the IT Act** [\[43\]][43] [\[45\]][45]. Until then, section 43A and the rules made under it remain in force [\[46\]][46].
- CERT-In's six-hour incident reporting direction is separate and already applies [\[47\]][47].

**India: ABDM and ABHA.**

- **ABHA** (Ayushman Bharat Health Account) is "a unique 14-digit number assigned to individuals" for accessing health records digitally [\[49\]][49].
- Records are exchanged through the **Health Information Exchange and Consent Manager (HIE-CM)**, based on the patient's consent [\[49\]][49].
- The National Health Authority finalised the **Health Data Management Policy** in December 2020, and released a revised draft for consultation in April 2022 [\[50\]][50].
- For an imaging centre joining ABDM, the practical meaning is simple: imaging reports and studies become shareable health records, so **the PACS behind the integration must meet the same bar as the integration itself.**

**One control, many laws.**

| Control from this guide | HIPAA | DPDP Act | CERT-In | GDPR |
|---|---|---|---|---|
| TLS on DICOM links | Transmission security [\[37\]][37] | Reasonable security safeguards [\[43\]][43] | | Security of processing |
| Mutual TLS, user identity | Person or entity authentication [\[37\]][37] | Reasonable security safeguards | | Security of processing |
| Audit logging | Audit controls [\[37\]][37] | Logs under Rule 6 [\[44\]][44] | 180-day log retention [\[47\]][47] | Accountability |
| Annex E de-identification | De-identification standard [\[38\]][38] | Reduces the personal data you hold | | Data minimisation |
| Incident response plan | 60-day notice [\[39\]][39] | Board and individuals, 72-hour detail [\[44\]][44] | 6-hour report [\[47\]][47] | 72-hour notice [\[51\]][51] |

---

## Myths vs reality

| Myth | Reality |
|---|---|
| "DICOM is a medical standard, so it is secure by default." | The classic network protocol is plain text and unauthenticated unless you configure a security profile. In the lab, the patient name is readable in a packet capture. |
| "The AE title is a password." | It is a 16-byte label that the client chooses and sends in clear text [\[3\]][3]. |
| "DICOM has no security features." | PS3.15 defines TLS profiles, user identity negotiation, digital signatures, de-identification and audit messages [\[5\]][5]. The problem is deployment. Aplite found effective authorisation on less than 1% of exposed servers [\[31\]][31]. |
| "Our PACS is on the internal network, so it is safe." | Internal networks get compromised. WannaCry spread inside NHS trusts [\[36\]][36], and the CT-GAN team intercepted scans inside a hospital network during a penetration test [\[32\]][32]. |
| "DICOM always runs on port 104." | 104 is the well-known port, 11112 is the registered alternative, and 2762 is recommended for TLS [\[3\]][3] [\[6\]][6] [\[11\]][11]. Ports are configurable, and the port says nothing about encryption. |
| "A `.dcm` file is just an image. It cannot carry malware." | The 128-byte preamble can hold another file format's header, including an executable one (CVE-2019-11687). Someone still has to execute the file [\[28\]][28]. |
| "Opening a polyglot DICOM file in a viewer infects the workstation." | Not through the preamble issue. That requires execution [\[28\]][28]. Viewer **parser bugs** are a separate and real risk, which is why patching matters. |
| "We removed the patient name, so the data is anonymous." | Identifiers remain in nested sequences, private tags, UIDs, device fields, burned-in pixels, and sometimes the anatomy [\[8\]][8] [\[33\]][33]. |
| "TLS fixes DICOM security." | TLS protects the link and can authenticate the peer. It does not fix parser bugs, weak access rules inside the application, bad de-identification, or files that arrive on a CD. |
| "`dcmqrscp` is a free PACS." | Its own man page says it is "intended to be used in DICOM demonstrations and as a compatibility test tool" [\[20\]][20]. |
| "We run the latest DCMTK release, so we are patched." | Two CVEs published in November 2026 affect 3.7.1 and are fixed only in git [\[24\]][24]. |

---

## Safe learning lab

You will run a DICOM receiver and sender in an **isolated Docker network**: first in plain text, then over mutual TLS. You will then inspect a file and practise de-identification.

```mermaid
flowchart LR
    subgraph LAB["Docker network dicom-lab (created with --internal: no route to the internet)"]
        SCU["Sender container<br/>echoscu / storescu"]
        SCP["Receiver container (storescp)<br/>step 1: pacs, port 11112, plain<br/>step 2: pacs-tls, port 2762, TLS"]
        CAP["tcpdump inside the<br/>receiver container"]
        SCU -->|"C-ECHO, C-STORE"| SCP
        SCP -.-> CAP
    end
    VOL[("Volume dicom-lab-certs<br/>lab CA, keys, certificates")]
    VOL -.-> SCU
    VOL -.-> SCP
    INTERNET(["Internet / hospital networks"])
    LAB x--x INTERNET
```

> [!CAUTION]
> **Lab rules.** Use only the sample file baked into the image. Do not copy real studies into the lab. Do not publish any container port to your host or LAN (there is no `-p` flag anywhere below, on purpose). Do not point these tools at any address outside the `dicom-lab` network.

> [!NOTE]
> I ran every command in this section on 9 December 2026 with Docker 29 on Windows 11. The image contained DCMTK 3.6.9 with OpenSSL 3.5.7, which is what Debian 13 ships. That is older than upstream 3.7.1 and has known CVEs. This is acceptable **only** because the lab network is isolated. Commands are written for a POSIX shell (Linux, macOS, WSL). In Git Bash on Windows, set `MSYS_NO_PATHCONV=1` first so that paths such as `/samples` are not rewritten.

### Step 0: build the lab image

The sample is `CT_small.dcm` from the pydicom project's public test data [\[53\]][53]. Its patient name is the placeholder `CompressedSamples^CT1`, and its institution name is `JFK IMAGING CENTER`. You will search for both strings later.

Save this as `Dockerfile` in an empty folder:

```dockerfile
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends dcmtk openssl tcpdump curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home lab \
 && mkdir -p /samples /certs /home/lab/inbox \
 && curl -fsSL -o /samples/CT_small.dcm \
      https://raw.githubusercontent.com/pydicom/pydicom/v3.0.1/src/pydicom/data/test_files/CT_small.dcm \
 && chown -R lab:lab /samples /certs /home/lab
USER lab
WORKDIR /home/lab
```

Build it, then create the isolated network:

```bash
docker build -t dcmtk-lab .
docker network create --internal dicom-lab
```

Check what you have:

```bash
docker run --rm --network none dcmtk-lab storescp --version
docker run --rm --network none dcmtk-lab dcmftest /samples/CT_small.dcm
docker run --rm --network none dcmtk-lab storescp --list-profiles
docker network inspect -f '{{.Internal}}' dicom-lab
```

`dcmftest` should answer `yes: /samples/CT_small.dcm`. The profile list should start with `BCP 195 RFC 8996 TLS Profile (default)`. The last command must print `true`: Docker created the network as internal, with no route to the outside. **If it prints anything else, stop and recreate the network.**

### Step 1: plaintext exchange

Start the receiver. `-aet` sets its AE title and `-od` the output directory:

```bash
docker run -d --name pacs --network dicom-lab dcmtk-lab \
  storescp -v -aet LABPACS -od /home/lab/inbox 11112
```

Send a DICOM "ping":

```bash
docker run --rm --network dicom-lab dcmtk-lab \
  echoscu -v -aet LABSCU -aec LABPACS pacs 11112
```

You should see `Association Accepted` and `Received Echo Response (Success)`.

**See for yourself that the AE title is not authentication.** Use names the receiver has never heard of:

```bash
docker run --rm --network dicom-lab dcmtk-lab \
  echoscu -v -aet ANYONE -aec WRONGNAME pacs 11112
```

It still succeeds. `storescp` in this mode accepts any calling and called AE title.

Start a capture inside the receiver container, then send the image:

```bash
docker exec -u root -d pacs sh -c 'tcpdump -l -i eth0 -A tcp port 11112 > /tmp/plain.txt 2>/dev/null'

docker run --rm --network dicom-lab dcmtk-lab \
  storescu -v -aet LABSCU -aec LABPACS pacs 11112 /samples/CT_small.dcm

docker exec pacs ls -l /home/lab/inbox
```

Now look for the patient name in the captured traffic:

```bash
docker exec -u root pacs grep -a -o "CompressedSamples.CT1" /tmp/plain.txt
docker exec -u root pacs grep -a -o "JFK IMAGING CENTER" /tmp/plain.txt
```

Both strings appear. **That is what every device on the path can read when DICOM runs without TLS.**

Remove the plain-text receiver:

```bash
docker rm -f pacs
```

### Step 2: the same exchange over TLS

Create a small lab certificate authority and one certificate each for the receiver and the sender. The files live in a Docker volume:

```bash
docker volume create dicom-lab-certs

docker run --rm -v dicom-lab-certs:/certs dcmtk-lab sh -c '
  cd /certs &&
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=DICOM Lab CA" -keyout ca.key -out ca.pem &&
  for n in pacs scu; do
    openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout $n.key -out $n.csr &&
    openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -out $n.pem
  done'
```

> [!NOTE]
> Lab shortcut: every container mounts the whole volume, including the CA key and the other side's key. In a real deployment each device holds **only its own** private key, and the CA key stays offline.

Start the receiver with TLS on the recommended port. `+tls` takes the private key and the certificate. `+cf` adds the CA to trust. Peer certificates are required by default:

```bash
docker run -d --name pacs-tls --network dicom-lab -v dicom-lab-certs:/certs:ro dcmtk-lab \
  storescp -v -aet LABPACS -od /home/lab/inbox \
  +tls /certs/pacs.key /certs/pacs.pem +cf /certs/ca.pem 2762

docker exec -u root -d pacs-tls sh -c 'tcpdump -l -i eth0 -A tcp port 2762 > /tmp/tls.txt 2>/dev/null'
```

Echo and store, this time with the sender's key and certificate:

```bash
docker run --rm --network dicom-lab -v dicom-lab-certs:/certs:ro dcmtk-lab \
  echoscu -v -aec LABPACS +tls /certs/scu.key /certs/scu.pem +cf /certs/ca.pem pacs-tls 2762

docker run --rm --network dicom-lab -v dicom-lab-certs:/certs:ro dcmtk-lab \
  storescu -v -aec LABPACS +tls /certs/scu.key /certs/scu.pem +cf /certs/ca.pem \
  pacs-tls 2762 /samples/CT_small.dcm
```

Search the capture again:

```bash
docker exec -u root pacs-tls grep -a -c "CompressedSamples" /tmp/tls.txt
```

The count is `0`. The capture file is not empty. It is just unreadable.

**Now try to get in without the right credentials.** Both of these should fail:

```bash
# A plain-text client against the TLS port
docker run --rm --network dicom-lab dcmtk-lab echoscu -aec LABPACS pacs-tls 2762

# A TLS client with no certificate of its own
docker run --rm --network dicom-lab -v dicom-lab-certs:/certs:ro dcmtk-lab \
  echoscu -aec LABPACS +tla +cf /certs/ca.pem pacs-tls 2762

docker logs pacs-tls
```

The clients report `Association Request Failed`. The receiver log shows `TLS error: wrong version number` for the first and `TLS error: peer did not return a certificate` for the second. Neither client reached the DICOM parser.

| | Plaintext (step 1) | Mutual TLS (step 2) |
|---|---|---|
| Patient name visible on the wire | Yes | No |
| Peer with an invented AE title | Accepted | Accepted only with a certificate from the lab CA. The AE title itself is still not checked. |
| Peer with no certificate | Accepted | Rejected during the handshake |

### Step 3: inspect a file with dcmdump

Work in a container with **no network at all**:

```bash
docker run --rm -it --network none dcmtk-lab sh
```

Inside that shell:

```sh
cp /samples/CT_small.dcm work.dcm

dcmdump work.dcm | head -n 12
dcmdump +P PatientName +P PatientID +P InstitutionName +P StationName +P StudyDate +P StudyInstanceUID work.dcm
```

`+P` (`--search`) prints every occurrence of a tag, including those nested in sequences. Things to notice:

- The header shows the file meta information and the transfer syntax (`LittleEndianExplicit`).
- **Patient ID appears three times.** Two of them sit inside a sequence.
- The institution and station names are present.

Count the private (vendor) elements. These are the ones in odd-numbered groups:

```sh
dcmdump work.dcm | grep -c -E '^ *\([0-9a-f]{3}[13579bdf],'
```

The answer for this file is `179`.

### Step 4: a simple de-identification exercise with dcmodify

Still inside the offline container. First, the **naive** approach, changing only the top-level tags:

```sh
dcmodify -nb -m "(0010,0010)=ANON^LAB" -m "(0010,0020)=LAB0001" work.dcm
dcmdump +P PatientName +P PatientID work.dcm
```

The name is replaced, but **two original Patient IDs are still there** inside the sequence. This is a very easy de-identification mistake to make.

Now a more careful pass:

```sh
dcmodify -nb \
  -ma "(0010,0020)=LAB0001" \
  -ea "(0008,0080)" -ea "(0008,0090)" -ea "(0008,1010)" -ea "(0008,0050)" \
  -ep -gst -gse -gin \
  -i "(0012,0062)=YES" \
  -i "(0012,0063)=Lab exercise: dcmodify, NOT a full PS3.15 Annex E profile" \
  work.dcm

dcmdump +P PatientName +P PatientID +P InstitutionName +P PatientIdentityRemoved +P DeidentificationMethod +P StudyInstanceUID work.dcm
dcmdump work.dcm | grep -c -E '^ *\([0-9a-f]{3}[13579bdf],'
```

| Option | What it did |
|---|---|
| `-nb` | No backup file. The man page labels this "DANGEROUS". It is fine here because `work.dcm` is a copy. |
| `-ma "(0010,0020)=..."` | Modified **all** Patient ID elements, including the nested ones |
| `-ea "(gggg,eeee)"` | Erased all occurrences of Institution Name, Referring Physician's Name, Station Name and Accession Number |
| `-ep` | Erased all private data. The private element count is now `0`. |
| `-gst -gse -gin` | Generated new Study, Series and SOP Instance UIDs |
| `-i "(0012,0062)=YES"` | Recorded that patient identity was removed |
| `-i "(0012,0063)=..."` | Recorded, honestly, how |

**What is still wrong with the result?** Check each of these yourself with `dcmdump`:

1. The study date is unchanged.
2. Patient age and sex are still present. That may be fine, or not, depending on the purpose.
3. Nobody looked at the pixels for burned-in text.
4. If you process a second file from the same study, it gets a **different** new Study Instance UID, so the study falls apart.
5. Only the handful of tags named on the command line were handled. The Annex E table lists many more.

Type `exit` to leave the container. It is deleted with everything in it.

### Step 5: exercise

**Write a small script that flags DICOM files still containing PHI tags.**

Requirements:

1. Take one or more file names as arguments.
2. For each file, print `ok` or `FLAG`, and for flagged files, print why.
3. Flag a file if any identifying attribute you choose to check still has a value, at any nesting level.
4. Flag a file if it contains private elements.
5. Flag a file if Patient Identity Removed `(0012,0062)` is not `YES`.
6. Print a note when Burned In Annotation `(0028,0301)` is not `NO`, because that means a person must look at the pixels.
7. Exit with a non-zero status if anything was flagged, so that the script can gate a pipeline.

Then try to defeat your own script. Which identifiers does it miss? What would it take to catch them?

<details>
<summary>One possible solution (POSIX shell, using only dcmdump)</summary>

Save as `flag-phi.sh` next to your `Dockerfile`:

```sh
#!/bin/sh
# flag-phi.sh - flag DICOM files that still carry values in common identifying attributes.
# A teaching aid for the lab, not a de-identification validator.
TAGS="PatientName PatientID PatientBirthDate PatientAddress PatientTelephoneNumbers
OtherPatientNames ReferringPhysicianName PerformingPhysicianName
OperatorsName InstitutionName InstitutionAddress StationName AccessionNumber"
ALLOW='\[ANON\^LAB\]|\[LAB0001\]'        # placeholder values the lab itself writes
ARGS=$(printf ' +P %s' $TAGS)
status=0
for f in "$@"; do
  hits=$(dcmdump $ARGS "$f" | grep -v 'no value available' | grep -v -E "$ALLOW")
  private=$(dcmdump "$f" 2>/dev/null | grep -c -E '^ *\([0-9a-f]{3}[13579bdf],')
  removed=$(dcmdump +P PatientIdentityRemoved "$f" 2>/dev/null | grep -c '\[YES\]')
  burned=$(dcmdump +P BurnedInAnnotation "$f" 2>/dev/null | grep -c '\[NO\]')
  if [ -n "$hits" ] || [ "$private" -gt 0 ] || [ "$removed" -eq 0 ]; then
    status=1
    echo "FLAG  $f"
    [ -n "$hits" ] && echo "$hits" | sed 's/^/      /'
    [ "$private" -gt 0 ] && echo "      $private private (odd-group) elements present"
    [ "$removed" -eq 0 ] && echo "      PatientIdentityRemoved (0012,0062) is not YES"
  else
    echo "ok    $f"
  fi
  [ "$burned" -eq 0 ] && echo "      note: BurnedInAnnotation is not NO - inspect the pixels by eye"
done
exit $status
```

Run it offline against the untouched sample:

```bash
docker run --rm --network none -v "$PWD":/lab:ro dcmtk-lab \
  sh -c 'cp /samples/CT_small.dcm raw.dcm && sh /lab/flag-phi.sh raw.dcm'
```

It prints `FLAG raw.dcm`, lists the name, the three Patient IDs, the institution and the station, and reports 179 private elements.

Known gaps, on purpose: it checks a short list of tags, it trusts the placeholder values, it knows nothing about dates, UIDs or free-text descriptions, and it cannot see pixels. Passing this script does **not** mean a file is de-identified.

</details>

### Clean up

```bash
docker rm -f pacs pacs-tls
docker volume rm dicom-lab-certs
docker network rm dicom-lab
docker rmi dcmtk-lab
```

---

## Legal and ethics

```mermaid
flowchart TD
    Q{"Do I have written<br/>authorization from the<br/>system owner?"}
    Q -->|"No"| STOP["STOP.<br/>Lab only: your own containers,<br/>public sample files, documentation."]:::bad
    Q -->|"Yes"| SCOPE{"Is this system, this action<br/>and this time window<br/>inside the written scope?"}
    SCOPE -->|"No / unsure"| STOP
    SCOPE -->|"Yes"| DATA{"Could the test touch<br/>real patient data or a<br/>device in clinical use?"}
    DATA -->|"Yes"| CARE["Agree safeguards first:<br/>test system or maintenance window,<br/>clinical engineering present,<br/>no copying of PHI."]:::warn
    DATA -->|"No"| OK["Proceed under the contract.<br/>Log everything. Report findings<br/>to the owner only."]:::good
    CARE --> OK

    classDef bad fill:#fdd,stroke:#c00,color:#600;
    classDef warn fill:#ffe9c4,stroke:#c80,color:#630;
    classDef good fill:#dfd,stroke:#080,color:#030;
```

### ✅ Do

- Learn the protocol from the standard and from your own lab.
- Use **public or synthetic** DICOM files. Create your own with `dump2dcm` or `img2dcm` if you need specific content.
- Test hospital systems only under a **written, scoped agreement**, with clinical engineering involved. A scanner that stops responding is a patient safety problem.
- Check **your own** organisation's exposure: firewall rules, cloud security groups, forgotten test servers.
- Report vulnerabilities privately, through the channels below.
- Treat any PHI you see by accident as confidential. Stop, do not copy it, and tell the owner.

### ❌ Don't

- **Don't connect to imaging servers you find on the internet**, not even "just a C-ECHO" or "just to check". Unauthorised access is an offence [\[42\]][42] [\[46\]][46], and a query returns real people's medical data.
- **Don't download, keep or share** patient studies from open servers "as proof". Describe what you saw instead.
- **Don't fuzz or send malformed traffic** to systems you do not own.
- **Don't publish** working attack tooling, server addresses or AE titles of vulnerable sites.
- **Don't use real patient data** for learning, demos, screenshots or bug reports, even if you have legitimate access to it at work.
- **Don't call data "anonymised"** because the name field is empty.

### Responsible disclosure

| You found a problem in... | Report it to | Notes |
|---|---|---|
| **A product** (PACS, viewer, modality) | The vendor's product security team (PSIRT) | Look for a security contact or a `security.txt` on the vendor's site. If there is no response, use a coordinator. |
| **DCMTK** | The DCMTK maintainers, **by email to `bugs@dcmtk.org`**. The contribution guide says security issues must never be reported in the public forum or elsewhere in public [\[23\]][23]. | The NVD description of CVE-2026-12805 says the vendor "responded in a very professional manner and quickly released a fixed version" [\[24\]][24]. |
| **Any product, and you need a coordinator** | **CISA**, which coordinates disclosure with vendors and takes reports through its VINCE-NT platform [\[52\]][52] | CISA also publishes the ICS Medical Advisories [\[25\]][25] |
| **Any product, in or affecting India** | **CERT-In**, under its Responsible Vulnerability Disclosure and Coordination Policy [\[48\]][48] | Its stated purpose is "to ensure that affected vendors/OEMs get sufficient time to remediate the vulnerability" |
| **An exposed server at a specific hospital** | That organisation's security or privacy contact. If you cannot reach them, the national CERT. | Report what is exposed and how you noticed. Do not retrieve data to prove it. |

Give the owner time to fix the issue before saying anything in public, and agree the timing with them or with the coordinator.

---

## Timeline

```mermaid
timeline
    title DICOM, DCMTK and imaging security, 1983 to 2026
    1983 : ACR and NEMA form a joint standards committee
    1985 : ACR-NEMA 300, the first standard, is released
    1988 : Second version of ACR-NEMA 300
    1993 : Third version moves to TCP/IP networks and becomes DICOM : OFFIS shows its implementation at RSNA 93
    1996 : The OFFIS software is renamed DCMTK with release 3.0
    2004 : WADO adds image retrieval over HTTP
    2013 : RESTful web services defined (DICOMweb)
    2017 : WannaCry affects at least 81 of 236 NHS trusts in England
    2019 : CVE-2019-11687 preamble issue published : CT-GAN tampering study at USENIX Security : Greenbone and ProPublica report exposed imaging servers
    2020 : NIST SP 1800-24 Securing PACS
    2022 : CISA advisory ICSMA-22-174-01 for DCMTK : DCMTK 3.6.7
    2023 : India DPDP Act receives assent : Aplite reports 3,806 exposed servers at Black Hat Europe
    2025 : HIPAA Security Rule update proposed : India DPDP Rules notified : DCMTK 3.7.0
    2026 : CISA advisory ICSMA-26-181-01 for DCMTK : DCMTK 3.7.1
```

Sources for the timeline: DICOM history [\[12\]][12], DCMTK history and tags [\[18\]][18], and the references cited in the sections above.

---

## Glossary

| Term | Meaning |
|---|---|
| **ABDM** | Ayushman Bharat Digital Mission: India's national digital health programme |
| **ABHA** | Ayushman Bharat Health Account: a 14-digit health account number under ABDM |
| **AE title** | Application Entity title: the name of a DICOM application, up to 16 characters |
| **Association** | A DICOM network session between two applications |
| **ATNA** | Audit Trail and Node Authentication: an IHE profile for secure nodes and audit logging |
| **C-ECHO / C-STORE / C-FIND / C-MOVE / C-GET** | DIMSE services: verify, store, query, retrieve to a third party, retrieve on the same association |
| **CERT-In** | Indian Computer Emergency Response Team |
| **CISA** | US Cybersecurity and Infrastructure Security Agency |
| **CVE** | Common Vulnerabilities and Exposures: a public identifier for a vulnerability |
| **Data element** | One attribute in a DICOM data set: tag, type, length, value |
| **DCMTK** | DICOM Toolkit: open-source DICOM libraries and tools from OFFIS |
| **De-identification** | Removing or changing data so that it no longer identifies a person |
| **DICOM** | Digital Imaging and Communications in Medicine |
| **DICOMweb** | DICOM's web services (PS3.18): QIDO-RS, WADO-RS, STOW-RS and others |
| **DIMSE** | DICOM Message Service Element: the classic command set (C-STORE and so on) |
| **DPDP Act** | India's Digital Personal Data Protection Act, 2023 |
| **HIE-CM** | Health Information Exchange and Consent Manager (ABDM) |
| **HIPAA** | US Health Insurance Portability and Accountability Act |
| **IOD** | Information Object Definition: the attribute template for a kind of object |
| **Modality** | An imaging device such as a CT or MR scanner |
| **NVD** | US National Vulnerability Database |
| **PACS** | Picture Archiving and Communication System: the image archive and its services |
| **PDU** | Protocol Data Unit: a message of the DICOM Upper Layer protocol, such as A-ASSOCIATE-RQ |
| **PHI** | Protected Health Information |
| **Preamble** | The first 128 bytes of a DICOM Part 10 file |
| **Presentation context** | A proposed pairing of a SOP class with transfer syntaxes, negotiated at association setup |
| **Private tag** | A vendor-defined data element in an odd-numbered group |
| **PSIRT** | Product Security Incident Response Team |
| **RIS / HIS** | Radiology Information System / Hospital Information System |
| **SBOM** | Software Bill of Materials |
| **SCP / SCU** | Service Class Provider (server role) / Service Class User (client role) |
| **SOP class** | Service-Object Pair class: an IOD combined with a service |
| **Transfer syntax** | The encoding of a data set: byte order, explicit or implicit types, compression |
| **UID** | Unique Identifier: a dotted number that identifies a class, a study, a series or an instance |
| **VNA** | Vendor Neutral Archive |

---

## References

Sources were read in December 2026. Numbers match the citations in the text.

**The DICOM standard and related standards**

1. DICOM Standards Committee, [*The current DICOM standard*][1] (all parts)
2. DICOM PS3.10, [*Media Storage and File Format*, chapter 7: DICOM File Format][2]
3. DICOM PS3.8, [*Network Communication Support for Message Exchange*][3] (Upper Layer protocol, PDUs, AE titles, port numbers)
4. DICOM PS3.7, [*Message Exchange*][4] (DIMSE services; Annex D.3.3.7, User Identity Negotiation)
5. DICOM PS3.15, [*Security and System Management Profiles*][5] (Annex A audit, Annex B secure transport, Annex C digital signatures)
6. DICOM PS3.15, [Annex B.12: BCP 195 RFC 8996, 9325 TLS Secure Transport Connection Profile][6]
7. DICOM PS3.15, [Annex B.13: Modified BCP 195 RFC 8996, 9325 TLS Secure Transport Connection Profile][7]
8. DICOM PS3.15, [Annex E: Attribute Confidentiality Profiles][8] (and [E.3, the options](https://dicom.nema.org/medical/dicom/current/output/chtml/part15/sect_E.3.html))
9. DICOM PS3.6, [*Data Dictionary*, Annex A: Registry of DICOM Unique Identifiers][9]
10. DICOM PS3.18, [*Web Services*, chapter 10: Studies Service][10]
11. IANA, [*Service Name and Transport Protocol Port Number Registry*][11] (entries `acr-nema`, `dicom`, `dicom-iscl`, `dicom-tls`)
12. DICOM Standards Committee, [*History*][12]
13. DICOM Standards Committee, [*Security*][13] (includes the statement on CVE-2019-11687)
14. DICOM Standards Committee, [*FAQ: DICOM 128-byte preamble*][14] (PDF)
15. ISO, [*ISO 12052:2017, Health informatics: Digital imaging and communication in medicine (DICOM) including workflow and data management*][15]
16. IHE, [*IT Infrastructure Technical Framework, Volume 1, section 9: Audit Trail and Node Authentication (ATNA)*][16]

**DCMTK**

17. OFFIS, [*DCMTK: DICOM Toolkit*][17] (project home)
18. OFFIS, [DCMTK source repository][18] (files `HISTORY`, `COPYRIGHT`, `INSTALL`, `CMake/3rdparty.cmake`, release tags and commit history)
19. OFFIS, [*DCMTK 3.7.1 release announcement* (`ANNOUNCE`)][19]
20. OFFIS, [DCMTK documentation and man pages][20] (`storescp`, `storescu`, `echoscu`, `getscu`, `dcmqrscp`, `dcmdump`, `dcmodify`, `dcmsign` and others; man page sources are in each module's `docs` folder in the repository)
21. OFFIS, [`dcmqrscp` configuration documentation (`dcmqrcnf.txt`)][21]
22. OFFIS, [DCMTK issue tracker][22]
23. OFFIS, [*Contributing to DCMTK* (`CONTRIBUTING.md`)][23] (how to report bugs and security issues)

**Vulnerabilities and advisories**

24. NIST, [National Vulnerability Database, keyword search `dcmtk`][24] (41 records on 9 December 2026; individual CVE pages are linked in the table)
25. CISA, [*ICSMA-22-174-01: OFFIS DCMTK*][25] (23 June 2022)
26. CISA, [*ICSMA-26-181-01: OFFIS DCMTK Toolkit*][26] (30 June 2026)
27. CISA, [*ICS-ALERT-19-162-01: DICOM Standard in Medical Devices*][27] (June 2019)
28. NIST, [NVD entry for CVE-2019-11687][28]

**Published research and reports**

29. Greenbone Networks, [*Unprotected patient data in the Internet: a review 60 days later*][29] (17 November 2019)
30. J. Gillum, J. Kao, J. Larson, ProPublica, [*Millions of Americans' Medical Images and Data Are Available on the Internet*][30] (17 September 2019)
31. S. Yazdanmehr, Aplite GmbH, [*Millions of Patient Records at Risk: The Perils of Legacy Protocols*][31], Black Hat Europe 2023 (slides)
32. Y. Mirsky, T. Mahler, I. Shelef, Y. Elovici, [*CT-GAN: Malicious Tampering of 3D Medical Imagery using Deep Learning*][32], USENIX Security 2019 ([arXiv:1901.03597](https://arxiv.org/abs/1901.03597))
33. C. G. Schwarz et al., [*Identification of Anonymous MRI Research Participants with Face-Recognition Software*][33], N Engl J Med 2019;381:1684-1686
34. NIST NCCoE, [*SP 1800-24: Securing Picture Archiving and Communication System (PACS): Cybersecurity for the Healthcare Sector*][34] (December 2020)
35. Palo Alto Networks Unit 42, [*2020 Unit 42 IoT Threat Report*][35] (March 2020)
36. UK National Audit Office, [*Investigation: WannaCry cyber attack and the NHS*][36] (October 2017)

**Law and regulation**

37. US, [45 CFR 164.312: Technical safeguards][37] (HIPAA Security Rule)
38. US, [45 CFR 164.514: Other requirements relating to uses and disclosures of protected health information][38] (de-identification)
39. US, [45 CFR 164.404][39] and [164.408](https://www.ecfr.gov/current/title-45/section-164.408) (HIPAA Breach Notification Rule)
40. US HHS, [*HIPAA Security Rule To Strengthen the Cybersecurity of Electronic Protected Health Information*][40], proposed rule, Federal Register, 6 January 2025
41. US, [21 U.S.C. 360n-2: Ensuring cybersecurity of devices][41] (FD&C Act section 524B)
42. US, [18 U.S.C. 1030: Fraud and related activity in connection with computers][42]
43. India, [*The Digital Personal Data Protection Act, 2023* (No. 22 of 2023)][43]
44. India, MeitY, [*Digital Personal Data Protection Rules, 2025*, G.S.R. 846(E)][44]
45. India, MeitY, [Notification G.S.R. 843(E), commencement of the DPDP Act][45] (13 November 2025)
46. India, [*The Information Technology Act, 2000*][46] (sections 43, 43A, 66, 70B, 72A)
47. CERT-In, [*Directions under sub-section (6) of section 70B of the Information Technology Act, 2000*][47] (28 April 2022)
48. CERT-In, [*Responsible Vulnerability Disclosure and Coordination Policy*][48]
49. National Health Authority, [*A brief guide on Ayushman Bharat Digital Mission (ABDM) and its various building blocks*][49]
50. Press Information Bureau, [*National Health Authority releases revised draft of Health Data Management (HDM) policy*][50] (23 April 2022)
51. EU, [*Regulation (EU) 2016/679 (General Data Protection Regulation)*][51]
52. CISA, [*Coordinated Vulnerability Disclosure Process*][52]

**Lab material**

53. pydicom contributors, [pydicom test data files][53] (`CT_small.dcm`, release v3.0.1)

---

## Closing reminder

Copyright © 2026 Teja Punna. Licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See [LICENSE](LICENSE). You may share and adapt this with attribution. Please keep the educational-use disclaimer.

> **Reminder:** behind every DICOM object is a person who was ill, worried, or both. Understanding how imaging systems fail is how defenders fix them. Touching a system or a study you were not authorised to touch is how patients get hurt and researchers end up in court. Stay in the lab, get it in writing, and report what you find.

[1]: https://www.dicomstandard.org/current
[2]: https://dicom.nema.org/medical/dicom/current/output/chtml/part10/chapter_7.html
[3]: https://dicom.nema.org/medical/dicom/current/output/html/part08.html
[4]: https://dicom.nema.org/medical/dicom/current/output/chtml/part07/PS3.7.html
[5]: https://dicom.nema.org/medical/dicom/current/output/chtml/part15/PS3.15.html
[6]: https://dicom.nema.org/medical/dicom/current/output/chtml/part15/sect_B.12.html
[7]: https://dicom.nema.org/medical/dicom/current/output/chtml/part15/sect_B.13.html
[8]: https://dicom.nema.org/medical/dicom/current/output/chtml/part15/chapter_E.html
[9]: https://dicom.nema.org/medical/dicom/current/output/chtml/part06/chapter_A.html
[10]: https://dicom.nema.org/medical/dicom/current/output/chtml/part18/chapter_10.html
[11]: https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.xhtml?search=dicom
[12]: https://www.dicomstandard.org/history
[13]: https://www.dicomstandard.org/security
[14]: https://www.dicomstandard.org/docs/librariesprovider2/dicomdocuments/wp-cotent/uploads/2019/05/faq-dicom-128-byte-preamble-posted1-1.pdf
[15]: https://www.iso.org/standard/72941.html
[16]: https://profiles.ihe.net/ITI/TF/Volume1/ch-9.html
[17]: https://dicom.offis.de/en/dcmtk/
[18]: https://github.com/DCMTK/dcmtk
[19]: https://dicom.offis.de/download/dcmtk/dcmtk371/ANNOUNCE
[20]: https://support.dcmtk.org/docs/
[21]: https://github.com/DCMTK/dcmtk/blob/master/dcmqrdb/docs/dcmqrcnf.txt
[22]: https://support.dcmtk.org/redmine/projects/dcmtk/issues
[23]: https://github.com/DCMTK/dcmtk/blob/master/CONTRIBUTING.md
[24]: https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=dcmtk
[25]: https://www.cisa.gov/news-events/ics-medical-advisories/icsma-22-174-01
[26]: https://www.cisa.gov/news-events/ics-medical-advisories/icsma-26-181-01
[27]: https://www.cisa.gov/news-events/ics-alerts/ics-alert-19-162-01
[28]: https://nvd.nist.gov/vuln/detail/CVE-2019-11687
[29]: https://www.greenbone.net/wp-content/uploads/Greenbone_Security_Report_Unprotected_Patient_Data_a_Review.pdf
[30]: https://www.propublica.org/article/millions-of-americans-medical-images-and-data-are-available-on-the-internet
[31]: https://i.blackhat.com/EU-23/Presentations/EU-23-Yazdanmehr-Millions_of_Patient_Records_at_Risk.pdf
[32]: https://www.usenix.org/conference/usenixsecurity19/presentation/mirsky
[33]: https://doi.org/10.1056/NEJMc1908881
[34]: https://csrc.nist.gov/pubs/sp/1800/24/final
[35]: https://unit42.paloaltonetworks.com/iot-threat-report-2020/
[36]: https://www.nao.org.uk/reports/investigation-wannacry-cyber-attack-and-the-nhs/
[37]: https://www.ecfr.gov/current/title-45/section-164.312
[38]: https://www.ecfr.gov/current/title-45/section-164.514
[39]: https://www.ecfr.gov/current/title-45/section-164.404
[40]: https://www.federalregister.gov/documents/2025/01/06/2024-30983/hipaa-security-rule-to-strengthen-the-cybersecurity-of-electronic-protected-health-information
[41]: https://www.govinfo.gov/link/uscode/21/360n-2?type=usc&year=mostrecent&link-type=html
[42]: https://www.govinfo.gov/link/uscode/18/1030?type=usc&year=mostrecent&link-type=html
[43]: https://www.meity.gov.in/static/uploads/2024/06/2bf1f0e9f04e6fb4f8fef35e82c42aa5.pdf
[44]: https://www.meity.gov.in/static/uploads/2025/11/53450e6e5dc0bfa85ebd78686cadad39.pdf
[45]: https://egazette.gov.in/WriteReadData/2025/267647.pdf
[46]: https://www.indiacode.nic.in/bitstream/123456789/13116/1/it_act_2000_updated.pdf
[47]: https://www.cert-in.org.in/PDF/CERT-In_Directions_70B_28.04.2022.pdf
[48]: https://www.cert-in.org.in/RVDCP.jsp
[49]: https://abdm.gov.in/strapicms/uploads/ABDM_Building_Blocks_v8_3_External_Version_eabbc5c0f3_4_a96f40c645_5716a684de_b344369144.pdf
[50]: https://www.pib.gov.in/PressReleaseIframePage.aspx?PRID=1819324
[51]: https://eur-lex.europa.eu/eli/reg/2016/679/oj
[52]: https://www.cisa.gov/coordinated-vulnerability-disclosure-process
[53]: https://github.com/pydicom/pydicom/tree/v3.0.1/src/pydicom/data/test_files
