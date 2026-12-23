# ReverseOrq

ReverseOrq é uma plataforma de orquestração que centraliza ferramentas de análise estática, SAST e engenharia reversa em um único ambiente.

Projetada para auxiliar na análise de softwares de alto e baixo nível, a ferramenta integra recursos como análise de código-fonte, inspeção de binários, descompilação e disassembly, facilitando a investigação, compreensão e avaliação de aplicações.

Seu propósito é simplificar workflows de análise de software por meio da integração e orquestração de ferramentas especializadas.

## Instalação

Requer Kali Linux ou Debian/Ubuntu 64-bit.

```bash
git clone https://github.com/vinyamg/ReverseOrq.git ; cd ReverseOrq
bash instaladores/install_engenhariaReversa.sh   # Semgrep, Trivy, Gitleaks, Syft, Grype, Ghidra
bash instaladores/install_extras.sh              # demais ferramentas (binários, Android, Python/.NET, documentos, código, firmware)
```

Cada script segue mesmo se uma ferramenta falhar ao instalar; o que não foi possível instalar aparece no final. Ferramentas puramente gráficas (MobSF, dnSpyEx) ou sem pacote (retdec, kics) precisam de instalação manual — o `install_extras.sh` mostra como.

Confira o que está disponível:

```bash
python3 reorch.py doctor
```

## Uso

```bash
python3 reorch.py scan <alvo> [opções]
```

O `<alvo>` pode ser um binário (ELF, PE, .NET, Mach-O), um APK/JAR, um arquivo Python compilado, um documento (PDF/Office), uma imagem de firmware, ou uma pasta de projeto. O tipo é detectado automaticamente e só as ferramentas compatíveis rodam.

```bash
python3 reorch.py scan app.apk                        # perfil rápido (padrão)
python3 reorch.py scan binario -p full                 # inclui Ghidra, radare2, capa, angr...
python3 reorch.py scan binario -p deep                 # + retdec, dependency-check, CodeQL
python3 reorch.py scan ./projeto --yara-rules ./regras
python3 reorch.py scan firmware.bin -p full --timeout 3600
```

### Opções principais

| Opção | O que faz |
|---|---|
| `-p, --profile` | `quick` (padrão), `full` ou `deep` |
| `-j, --jobs` / `-t, --threads` | Paralelismo entre e dentro das ferramentas |
| `--only` / `--skip` | Lista de ferramentas a incluir ou pular (ex.: `--only yara,ghidra`) |
| `--timeout` | Segundos por ferramenta (padrão: 900) |
| `--no-cache` | Ignora o cache por SHA-256 e refaz tudo |
| `--exclude` / `--include-all` | Pastas extras a ignorar, ou analisar tudo (incl. `node_modules`, `dist`) |
| `--firmware` / `--no-firmware` | Força ou desliga a deteção/extração de firmware |
| `--html-context N` | Linhas de código mostradas em volta de cada achado no HTML |

### Saída

Cada análise gera uma pasta em `~/security-scans/<alvo>_<data>/`:

- **`report.html`** — painel navegável com os achados e o trecho de código em volta de cada linha apontada, destacando a linha vulnerável. Abra direto no navegador, funciona offline.
- **`report.md`** — resumo em texto.
- **`report.json`** — dados completos, para integrar com outras ferramentas.
- **`raw/`** — log e saída bruta de cada ferramenta.
- **`decompiled/`** — código gerado por Ghidra, jadx, ilspycmd etc.


## Aviso Legal (Disclaimer)

O ReverseOrq é uma ferramenta desenvolvida exclusivamente para fins educacionais, de pesquisa, auditoria e análise de segurança da informação.

O desenvolvedor e proprietário do projeto não se responsabilizam por quaisquer danos, prejuízos, incidentes ou consequências decorrentes do uso indevido da ferramenta, incluindo, mas não se limitando a, atividades não autorizadas, violação de privacidade, acesso indevido a sistemas ou utilização em desacordo com a legislação vigente.