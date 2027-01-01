# PROHORI AI — Tomar Kajer List (User Tasks)

Ei file ta tomar jonno. Project er code ami baniye dicchi, kintu kichu kaj shudhu tumi-i korte parba — tomar PC te run kora, GitHub account, screenshot, video, post. Niche step by step sajano ache. Jeta hoye jabe, checkbox e tick diye dio: `- [x]`

Dui ta bhag ache:
- **EKHON** — project ta run kore dekha ar publish korar jonno ja lagbe
- **PORE** — advance feature (Wazuh lab, Ollama, API key) er jonno ja lagbe, egula ekhon na korleo cholbe

> **Ekta important rule:** Password, API key, OTP — egula kokhono chat e pathaba na. API key lagle shudhu tomar PC er `.env` file e rakhba, GitHub e kokhono upload korba na.

---

## EKHON — Prothom dhap

### 1. Tomar PC er specs janao
- [ ] PC/laptop er **RAM** koto GB, seta bolo
- [ ] **Processor (CPU)** konta, seta bolo
- [ ] **Operating system** konta — Windows / Linux / Mac, version shoho bolo
- [ ] Hard disk / SSD te koto GB khali jayga ache bolo

Ken lagbe: PC durbol hole choto AI model use korbo, shoktishali hole boro model. Wazuh lab VM chalano jabe kina, setao specs dekhe bolte parbo.

Specs na janle: Windows e `Settings > System > About` e gele RAM ar processor dekhte parba.

### 2. Python install koro
- [ ] [python.org](https://www.python.org/downloads/) theke **Python 3.11 ba tar uporer version** download kore install koro
- [ ] Windows hole install er somoy **"Add python.exe to PATH"** checkbox ta obosshoi tick dio
- [ ] Install sesh hole terminal / PowerShell khule ei command chalao:

```bash
python3 --version
```

Windows e `python3` kaj na korle `python --version` try koro. Version number dekhale bujhba install thik ache. Na dekhale screenshot pathao, ami bole dicchi ki korte hobe.

### 3. Project ta run koro
- [ ] Project folder (`prohori-ai`) ta tomar PC te nao
- [ ] Terminal e project folder e dhuko:

```bash
cd prohori-ai
```

- [ ] Age test gula chaliye dekho shob thik ache kina:

```bash
python3 -m unittest discover -s tests -v
```

- [ ] Tarpor server start koro:

```bash
python3 -m backend.prohori.server --port 8000
```

- [ ] Browser e ei address khulo: **http://127.0.0.1:8000**
- [ ] Dashboard dekhte pele bujhba project cholche
- [ ] Bondho korte chaile terminal e `Ctrl + C` chap dao

Kono error ashle, error er lekha ta copy kore amake pathao. Nije nije guess kore code bodlaba na.

### 4. Dashboard ghure dekho ar screenshot nao
- [ ] Dashboard er prottek page khule dekho — Overview, Events, Alerts/Incidents, Entity Graph, AI Analyst, SOAR, Purple Team, Audit Ledger
- [ ] Demo/seed data diye ekta attack scenario chalao (scripts folder e thakbe, na bujhle amake jiggasa koro)
- [ ] Bhalo bhalo page er **screenshot** nao — ontoto 4-5 ta:
  - [ ] SOC Overview page
  - [ ] Entity Graph / Attack Story page
  - [ ] AI Analyst er answer (evidence citation shoho)
  - [ ] SOAR approval page
  - [ ] Purple Team coverage page
- [ ] Screenshot gula amake pathao — README te boshanor jonno lagbe

Screenshot neyar age kheyal rakho: screen e tomar personal info (email, password, file path e tomar naam) thakle seta crop kore bad dio.

### 5. GitHub repo create koro
- [ ] GitHub account na thakle [github.com](https://github.com) e account khulo
- [ ] Notun repository create koro, naam dao: `prohori-ai`
- [ ] Repository ta **Public** rakho (portfolio er jonno)
- [ ] README / .gitignore / license auto-create korar option gula **tick dio na** — project folder ei shob ready ache
- [ ] Repo create hole tar link ta amake pathao
- [ ] Tarpor project ta GitHub e upload (push) koro — command na janle amake bolo, ami step by step bole dicchi

**Upload er age obosshoi check koro:**
- [ ] `.env` file jeno upload na hoy (API key thakte pare)
- [ ] Database file (`data/` folder er bhitore) jeno upload na hoy
- [ ] Screenshot e personal info nai

### 6. Demo video banao
- [ ] 2-3 minute er ekta screen recording koro (Windows e `Win + G`, ba OBS Studio free te pawa jay)
- [ ] Video te ei flow ta dekhao:
  1. Server start kora
  2. Dashboard overview
  3. Ekta attack scenario → alert → incident
  4. Entity graph e attack story
  5. AI analyst ke proshno → evidence shoho answer
  6. SOAR action → dry-run → approval → rollback
- [ ] Kotha bolte na chaile screen e choto choto lekha (caption) diye bujhiye dao
- [ ] Video ta YouTube e **Unlisted** ba Public kore link ta README te boshao

Video perfect howa lagbe na. Manush dekhte chay project ta shotti chole kina.

### 7. LinkedIn post dao
- [ ] Post e ei jinish gula rakho:
  - Project er naam ar ek line e ki kore
  - 3-4 ta main feature (entity graph, UEBA, evidence-grounded AI, guarded SOAR)
  - 2-3 ta screenshot ba demo video link
  - GitHub repo link
  - Honest limitation — "v1, local-first, simulation-first response" — eta bolle borong bishwas bare
- [ ] Jeta project kore na, seta claim korba na. "Hallucination-free" ba "100% detection" emon kotha likhba na
- [ ] Post er draft ta age amake dekhiye nio, ami thik kore dicchi

---

## PORE — Advance dhap (ekhon na korleo cholbe)

### 8. Ollama install koro (local AI model er jonno)
- [ ] [ollama.com](https://ollama.com) theke Ollama install koro
- [ ] RAM onujayi model download koro:
  - RAM 8 GB hole: `ollama pull qwen2.5:1.5b`
  - RAM 16 GB ba beshi hole: `ollama pull qwen2.5:3b`
- [ ] Model download sesh hole amake janao, AI analyst er sathe connect kore dicchi

Mone rakho: Ollama charao project chole. Eta shudhu AI er answer gula aro natural korar jonno. Model tomar PC tei cholbe, data baire jabe na.

### 9. Wazuh lab VM setup koro (real telemetry er jonno)
Eta shobcheye advance dhap. Tarahura nai — age EKHON er kaj gula sesh koro.

- [ ] VirtualBox ba VMware install koro (free)
- [ ] Ekta Ubuntu VM banao (kompokkhe 4 GB RAM, 2 CPU, 50 GB disk dite parle bhalo)
- [ ] VM er network **Host-only ba Isolated** rakho — lab er jinish jeno tomar ashol network e na jay
- [ ] VM er bhitore Wazuh install koro (official guide follow kore)
- [ ] Chaile arekta Windows VM e Sysmon, ar network e Suricata boshao
- [ ] Setup hoye gele amake bolo, PROHORI AI er sathe live connect kore dicchi

**Safety rule:** Attack simulate korar tool (Atomic Red Team, Caldera) shudhu ei isolated lab VM er bhitorei chalaba. Nijer ashol PC ba onner network e kokhono na.

### 10. Optional API key nao (threat intel er jonno)
Egula charao project puropuri chole. Chaile pore nite paro:

- [ ] **VirusTotal** — free account khule API key nao
- [ ] **AbuseIPDB** — free account khule API key nao
- [ ] **AlienVault OTX** — free account khule API key nao
- [ ] Key gula shudhu tomar PC er `.env` file e rakho
- [ ] Key kokhono chat e, GitHub e, ba screenshot e pathaba na

### 11. Pore aro ja korte paro
- [ ] Project er naam e ekta logo/banner banao (Canva free te hobe)
- [ ] CV/resume te project ta add koro, GitHub link shoho
- [ ] University/college e demo deyar sujog thakle demo video ta diye practice koro
- [ ] Notun feature chaile amake bolo — ROADMAP.md te plan sajano ache

---

## Kothao atke gele

- Error ashle error er lekha copy kore pathao
- Kon step e atkecho, step number ta bolo (jemon: "3 number step e atkechi")
- Nije nije code delete ba bodol korba na — age amake jiggasa koro

Tumi shudhu ei list ta follow koro, baki technical kaj ami kore dicchi.
