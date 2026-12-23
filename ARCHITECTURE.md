# 구조

코드를 읽거나 고치려는 사람을 위한 문서입니다. 쓰는 방법은 [README.md](README.md)에 있습니다.

이 문서의 층 표와 의존 목록은 [tests/unit/test_architecture.py](tests/unit/test_architecture.py)가 실제 import와 비교합니다. 파일을 더하거나 import를 바꾸면 이 문서도 함께 고쳐야 시험이 통과합니다.

## 한눈에 보기

<p align="center"><img src="guide/images/overview.svg" alt="VM과 PC가 설치 목록을 관제 노드에 올리고 관제 노드가 판정해 결과 화면과 메일을 만드는 전체 구조" width="760"></p>

파란 상자가 이 저장소의 실행 파일입니다. 컴퓨터 사이의 화살표는 연결을 시작하는 쪽에서 나갑니다. 관제 노드에서 VM으로 가는 화살표는 없습니다. 예약 실행이 `kisa-sec-send`를 부르고, `kisa-sec-send`가 `kisa-sec-collect`를 부른 뒤 올립니다.

보내는 쪽에는 Python이 없습니다. 셸 스크립트(Linux)와 PowerShell 스크립트(Windows)가 설치 목록을 [정해진 형식](shared/INVENTORY-FORMAT.md)의 파일로 만들어 올립니다. 판정은 모두 관제 노드의 Python 코드가 합니다.

점검 한 번은 다섯 단계를 지납니다.

| 단계 | 하는 일 | 맡은 곳 |
|---|---|---|
| 1. 수집 | 설치 목록을 파일로 만듦 | `collector/`의 스크립트 |
| 2. 읽기 | 파일을 검사하며 읽음. 여러 대면 모두 읽음 | `inventory`, `batch`, `upload` |
| 3. 받기 | KISA 공지, KNVD, CVE 원본, Microsoft 자료, Grype 자료를 받아 보관 | `feeds/`, `grype`, `store` |
| 4. 판정 | 설치 버전을 취약한 범위와 비교 | `scan`, `scan_microsoft`, `judge/` |
| 5. 결과 | HTML 화면을 만들고, 지난 알림과 달라진 것을 메일로 알림 | `report`, `notify/` |

## 진입점

| 명령 | 시작하는 곳 | 하는 일 |
|---|---|---|
| `kisa-secmatch` | [cli.py](src/kisa_secmatch/cli.py)의 `main` | 점검하고 결과 화면을 만듦 |
| `kisa-secmatch notify ...` | `cli.main`이 [notify/command.py](src/kisa_secmatch/notify/command.py)의 `notify_main`으로 넘김 | 알림 설정, 받는 주소, 정기 점검 등록 방법 |
| `kisa-secmatch upload ...` | `cli.main`이 [upload/command.py](src/kisa_secmatch/upload/command.py)의 `upload_main`으로 넘김 | 관제 노드에서 실행할 스크립트를 만들고 업로드 상황을 보여 줌 |
| `sh kisa-sec-collect.sh` | [collector/linux](collector/linux/kisa-sec-collect.sh) | Linux 설치 목록 수집 |
| `sh kisa-sec-send.sh` | [collector/linux](collector/linux/kisa-sec-send.sh) | 수집해 관제 노드에 올림, 예약 실행 등록 |
| `kisa-sec-collect.ps1` | [collector/windows](collector/windows/kisa-sec-collect.ps1) | Windows 설치 목록 수집 |
| `kisa-sec-send.ps1` | [collector/windows](collector/windows/kisa-sec-send.ps1) | 수집해 관제 노드에 올림, 예약 실행 등록 |

## 층

Python 코드는 여덟 단으로 나뉩니다. **모듈은 자기와 같은 단이나 아래 단만 가져옵니다.** 이름은 `src/kisa_secmatch/` 아래의 경로입니다(`judge.linux`는 `judge/linux.py`).

| 단 | 층 | 모듈 |
|---|---|---|
| 7 | 명령 | `__main__`, `cli`, `notify.command`, `upload.command` |
| 6 | 알림 | `notify`, `notify.changes`, `notify.config`, `notify.message`, `notify.outbox`, `notify.smtp` |
| 5 | 화면과 업로드 | `report`, `upload`, `upload.linux`, `upload.windows` |
| 4 | 여러 대 묶음 | `batch`, `runlog`, `lock` |
| 3 | 점검 | `scan`, `scan_microsoft` |
| 2 | 판정 | `judge`, `judge.apps`, `judge.linux`, `judge.linux_packages`, `judge.microsoft`, `judge.package_versions`, `judge.parsing`, `judge.ranges`, `judge.windows`, `products` |
| 1 | 자료 | `feeds`, `feeds.http`, `feeds.kisa`, `feeds.msrc`, `feeds.office`, `feeds.vulns`, `grype`, `store` |
| 0 | 기초 | `kisa_secmatch`, `inventory`, `models`, `versions`, `output`, `marker` |

```mermaid
flowchart TD
    cmd["7 명령<br>cli, notify.command, upload.command"]
    notify["6 알림<br>notify/"]
    view["5 화면과 업로드<br>report, upload/"]
    batch["4 여러 대 묶음<br>batch, runlog, lock"]
    scan["3 점검<br>scan, scan_microsoft"]
    judge["2 판정<br>judge/, products"]
    feeds["1 자료<br>feeds/, grype, store"]
    base["0 기초<br>inventory, models, versions, output, marker"]
    cmd --> notify --> view --> batch --> scan --> judge --> feeds --> base
```

화살표는 "가져온다"는 뜻입니다. 그림에는 바로 아래 단만 그렸고, 실제로는 더 아래 단도 바로 가져옵니다(예: `cli`가 `store`를 가져옴).

## 코드 지도

### 명령 (7단)

| 파일 | 하는 일 |
|---|---|
| `cli.py` | 인자를 읽고 수집, 읽기, 점검, 화면, 알림을 순서대로 부름. 종료 코드를 정함 |
| `notify/command.py` | `notify setup\|probe\|add\|remove\|list\|test\|schedule` |
| `upload/command.py` | `upload server\|hostkey\|add\|remove\|list` |
| `__main__.py` | `python -m kisa_secmatch` |

### 알림 (6단)

| 파일 | 하는 일 |
|---|---|
| `notify/__init__.py` | 받는 사람마다 지난 알림과 비교해 보낼지 정하고 보냄 (`deliver`) |
| `notify/changes.py` | 점검 결과에서 알릴 것을 찾고, 마지막으로 알린 내용을 기록 |
| `notify/message.py` | 메일 제목과 본문 |
| `notify/smtp.py` | 메일 서버로 보냄. 암호화 연결만 씀 |
| `notify/outbox.py` | 메일 서버를 정하지 않았으면 파일로 저장 |
| `notify/config.py` | 알림 설정을 읽고 쓰며 받는 주소를 검사. 본인만 읽는 파일 쓰기(`write_private`) |

### 화면과 업로드 (5단)

| 파일 | 하는 일 |
|---|---|
| `report.py` | 판정 결과를 HTML로 만듦. 틀은 `templates/` |
| `upload/__init__.py` | VM 목록을 검사하고, 올라온 수집 결과를 읽음. 수집 스크립트가 받는 가장 낮은 버전(`MIN_COLLECTOR`)보다 오래됐는지 봄 |
| `upload/linux.py` | Linux 관제 노드에서 관리자가 실행할 스크립트를 만듦 |
| `upload/windows.py` | Windows 관제 노드에서 실행할 PowerShell 스크립트를 만듦 |

### 여러 대 묶음 (4단)

| 파일 | 하는 일 |
|---|---|
| `batch.py` | 수집 결과 여러 개를 읽고, 공지 자료를 한 번만 받아 차례로 판정 (`scan_all`) |
| `runlog.py` | 실행마다 화면 출력을 `data/logs`에 남김 |
| `lock.py` | 같은 data 폴더를 두 실행이 함께 쓰지 못하게 함 |

### 점검 (3단)

| 파일 | 하는 일 |
|---|---|
| `scan.py` | 자료를 모아 설치 목록 한 대를 판정 (`Scanner`) |
| `scan_microsoft.py` | Windows와 Microsoft 제품을 Microsoft 자료와 비교 |

### 판정 (2단)

네트워크, DB, 현재 시각을 직접 읽지 않습니다. 받은 자료와 설치 목록만으로 판정합니다.

| 파일 | 하는 일 |
|---|---|
| `judge/apps.py` | 일반 프로그램을 여러 자료로 판정 |
| `judge/ranges.py` | 설치 버전이 취약한 범위에 드는지 |
| `judge/parsing.py` | KISA 표와 CVE 원본의 범위를 읽음 |
| `judge/windows.py` | Windows 빌드 번호를 Microsoft 자료와 비교 |
| `judge/microsoft.py` | Office, Edge 등 Microsoft 제품 |
| `judge/linux.py` | Linux 패키지를 Grype에 넘길 형식으로 바꾸고, 결과를 KISA 공지와 연결 |
| `judge/linux_packages.py` | Linux 패키지 가운데 비교할 것을 고름 |
| `judge/package_versions.py` | dpkg와 rpm의 버전 순서 |
| `products.py` | 설치 이름과 취약점 자료의 제품 이름을 연결. 대응표는 `data/products.toml` |

### 자료 (1단)

| 파일 | 하는 일 |
|---|---|
| `feeds/http.py` | 시간 제한, 재시도, 보관을 적용한 HTTP 요청 |
| `feeds/kisa.py` | 보호나라 보안공지와 KNVD |
| `feeds/vulns.py` | CVE 원본과 실제 악용 목록 |
| `feeds/msrc.py` | Microsoft 보안 업데이트 자료 |
| `feeds/office.py` | Microsoft 365 앱의 보안 업데이트 빌드 |
| `grype.py` | 정해 둔 버전의 Grype를 받아 해시를 확인하고 실행 |
| `store.py` | 받은 자료를 SQLite에 보관 |

### 기초 (0단)

| 파일 | 하는 일 |
|---|---|
| `__init__.py` | 이 도구의 버전(`__version__`) |
| `inventory.py` | 수집 결과의 글자를 해석하고 검사(`parse_inventory`). 이 컴퓨터의 수집 스크립트를 부름(`collect`) |
| `models.py` | 여러 모듈이 함께 쓰는 자료형 (`Finding`, `Verdict`, `Notice` 등) |
| `versions.py` | 제품마다 형식이 다른 버전 비교 |
| `output.py` | 터미널 출력 |
| `marker.py` | 올리면 안 되는 파일에 넣는 표식 |

### Python이 아닌 것

<p align="center"><img src="guide/images/places.svg" alt="collector 폴더는 VM과 PC에, src 폴더는 관제 노드에 놓이고 문서와 시험은 설치하지 않는다는 그림" width="760"></p>

| 경로 | 하는 일 |
|---|---|
| `collector/linux/` | 수집과 보내기 (POSIX sh). root가 필요 없음 |
| `collector/windows/` | 수집과 보내기 (Windows PowerShell 5.1). 관리자 권한이 필요 없음 |
| `shared/` | 수집 결과 형식 문서와 예시 설정 |
| `guide/` | 쓰는 사람을 위한 자세한 설명과 적용 점검표 |
| `guide/images/` | 문서에 넣는 그림. `scripts/make_figures.py`가 만듦 |
| `scripts/make_figures.py` | 그림을 만드는 스크립트. 그림은 손으로 고치지 않음 |
| `scripts/check_private.py` | 올리면 안 되는 파일을 커밋과 push에서 막는 검사 |
| `tests/unit/` | Docker 없이 도는 시험 |
| `tests/integration/` | 실제 배포판 컨테이너에서 도는 시험 |
| `tests/windows/` | GitHub의 Windows 머신에서만 도는 시험 |
| `tests/vm/` | GitHub 머신 안에 실제 가상 머신을 띄워 도는 시험 (SELinux, CentOS 7의 systemd). 관련 파일이 바뀔 때와 매주 한 번 |

## 문서

문서는 읽는 사람에 따라 나뉘고, 코드와 어긋나지 않게 시험이 지킵니다.

| 문서 | 읽는 사람 | 내용 | 지키는 시험 |
|---|---|---|---|
| `README.md` | 처음 보는 사람 | 구조 그림, 주요 기능, 빠른 시작, 하려는 일별 안내, 지원 OS 요약 | `test_guides.py`, `test_figures.py` |
| `guide/cli.md`, `guide/os.md` | 옵션이나 지원 범위를 찾는 사람 | 옵션과 종료 코드, 지원 OS 전체 표 | `test_guides.py` |
| `guide/images/*.svg` | 모두 | 전체 구조, 판정 경로, 폴더가 놓이는 곳 | `test_figures.py` |
| `guide/deploy.md` | 실제 서버에 적용하는 사람 | 순서대로 따라 하는 점검표, 단계별 확인, 되돌리기 | `test_guides.py` |
| `guide/update.md` | 새 버전으로 올리는 사람 | 관제 노드와 VM의 스크립트를 올리는 순서, 되돌리기 | `test_guides.py` |
| `CHANGELOG.md` | 올릴지 정하는 사람 | 버전마다 바뀐 것과 업데이트할 때 할 일 | `test_version.py` |
| `guide/upload.md`, `notify.md`, `linux.md`, `results.md` | 기능을 자세히 알려는 사람 | 기능별 설명 | `test_guides.py` |
| `ARCHITECTURE.md` | 코드를 고치는 사람 | 층, 코드 지도, 의존 목록, 호출 순서 | `test_architecture.py` |
| `CONTRIBUTING.md` | 기여하는 사람 | 개발 규칙 | `test_guides.py` (링크) |
| `shared/INVENTORY-FORMAT.md` | 수집 스크립트를 고치는 사람 | 수집 결과 형식 | |

- `test_guides.py`는 문서에 적은 `uv run kisa-secmatch ...` 명령을 실제 인자 해석기에 넣어 보고, 점검표가 적은 출력 문구와 경로가 코드에 있는지, 문서 사이의 링크와 앵커가 맞는지, 문서용 주소만 쓰는지 확인합니다.
- `test_architecture.py`는 이 문서의 층 표, 코드 지도, 의존 목록, 진입점을 실제 코드와 비교합니다.
- `test_figures.py`는 저장된 그림이 스크립트로 다시 만든 것과 같은지, 그림에 적힌 파일, 옵션, 결과 이름이 실제로 있는지 확인합니다.

## 의존 목록

`a --> b`는 a가 b를 가져온다는 뜻입니다.

<!-- 의존 목록 시작 -->
```text
__main__ --> cli
batch --> feeds.http, inventory, scan
cli --> batch, feeds.http, feeds.kisa, grype, inventory, kisa_secmatch, lock, models, notify, notify.command, notify.config, notify.outbox, output, report, runlog, scan, store, upload, upload.command
feeds --> (없음)
feeds.http --> store
feeds.kisa --> feeds.http, models
feeds.msrc --> feeds.http
feeds.office --> feeds.http
feeds.vulns --> feeds.http, models
grype --> (없음)
inventory --> (없음)
judge --> (없음)
judge.apps --> judge.parsing, judge.ranges, models, products, versions
judge.linux --> inventory, judge.linux_packages, models
judge.linux_packages --> inventory
judge.microsoft --> feeds.office, inventory, judge.windows, models, versions
judge.package_versions --> (없음)
judge.parsing --> judge.ranges, versions
judge.ranges --> models, versions
judge.windows --> inventory, models, versions
kisa_secmatch --> (없음)
lock --> (없음)
marker --> (없음)
models --> versions
notify --> batch, notify.changes, notify.config, notify.message, notify.outbox, notify.smtp
notify.changes --> batch, inventory, judge.windows, marker, models, notify.config
notify.command --> lock, notify, notify.config, notify.outbox, notify.smtp, output
notify.config --> marker
notify.message --> marker, models, notify.changes, notify.config, report
notify.outbox --> notify.config
notify.smtp --> notify.config
output --> (없음)
products --> inventory, versions
report --> batch, inventory, judge.package_versions, judge.windows, models, scan, versions
runlog --> kisa_secmatch, marker
scan --> feeds.http, feeds.kisa, feeds.vulns, grype, inventory, judge.apps, judge.linux, judge.linux_packages, judge.microsoft, models, products, scan_microsoft, versions
scan_microsoft --> feeds.http, feeds.msrc, feeds.office, inventory, judge.apps, judge.microsoft, judge.windows, models, versions
store --> (없음)
upload --> batch, inventory
upload.command --> inventory, output, upload, upload.linux, upload.windows
upload.linux --> marker, upload
upload.windows --> marker, upload, upload.linux
versions --> (없음)
```
<!-- 의존 목록 끝 -->

## 호출 순서

<p align="center"><img src="guide/images/judging.svg" alt="설치 목록 한 대를 Microsoft 제품, 일반 프로그램, Linux 패키지의 세 경로로 판정해 한 화면에 모으는 그림" width="760"></p>

판정 경로는 셋이고 결과 화면은 하나입니다. 한 대는 운영체제에 따라 Windows의 두 경로나 Linux의 한 경로를 거칩니다. 같은 프로그램이라도 운영체제와 받은 곳에 따라 수정된 버전 번호가 달라서 경로를 나눕니다.

### 점검 (`kisa-secmatch --uploads 폴더 --notify`)

```mermaid
sequenceDiagram
    participant cli
    participant batch
    participant scan
    participant judge
    participant feeds
    participant report
    participant notify
    cli->>cli: main → run_log → _locked(DataLock) → _run → _scan
    cli->>batch: find_files, load (upload.load는 cli가 직접 부름)
    batch-->>cli: 읽은 목록, 읽지 못한 것
    cli->>batch: scan_all(읽은 목록)
    batch->>scan: fetch_sources (한 번만)
    scan->>feeds: KISA 공지, KNVD, 실제 악용 목록
    loop 한 대씩
        batch->>scan: Scanner.judge(설치 목록)
        scan->>feeds: CVE 원본, Microsoft 자료 (필요한 것만)
        scan->>judge: Windows는 judge.windows·microsoft·apps
        scan->>judge: Linux는 judge.linux + Grype
        judge-->>scan: Finding 목록
    end
    batch-->>cli: Checked 목록
    cli->>report: render_many → report.html
    cli->>notify: _notify → deliver
```

글자로 적으면 이렇습니다.

```text
cli.main
  run_log                      실행 기록을 엶
  _locked                      data 폴더를 잠금
    _run                       --notify면 알림 설정을 먼저 검사. 오류를 종료 코드로 바꾸고 실패를 알림
      _scan
        inventory.collect      이 컴퓨터를 점검할 때만
        batch.find_files, load --inventory의 파일들 (하나면 read_inventory)
        upload.load            --uploads의 폴더
        _prepare_grype         Linux 목록이 있을 때만
        batch.scan_all
          scan.fetch_sources   KISA 공지, KNVD, 실제 악용 목록을 한 번만 받음
          Scanner.judge        한 대씩. CVE 원본과 Microsoft 자료는 필요한 것만 받음
            _judge_pc          Windows: scan_microsoft, judge.apps
            _judge_linux       Linux: judge.linux, Grype
        report.render / render_many
        _notify                --notify일 때만
        webbrowser.open        --no-open이 없을 때만
```

### 알림 (`notify.deliver`)

```text
notify.deliver
  notify.ready                 설정을 읽고 검사
  changes.load_state           마지막으로 알린 내용
  changes.current_view         이번 점검 결과
  받는 사람마다
    changes.compare            지난 알림과 비교. 보낼 것이 없으면 건너뜀
    message.subject, body      제목과 본문
  sender.send                  smtp.py(메일 서버) 또는 outbox.py(파일)
  changes.remember             보낸 사람만 기록을 고침
  changes.save_state
```

보내지 못한 사람의 기록은 고치지 않습니다. 다음 실행 때 같은 내용을 다시 보냅니다.

### 올리기 (VM의 `kisa-sec-send.sh`)

```text
예약 실행 (systemd 타이머 또는 cron, 10분마다)
  kisa-sec-send.sh
    한국 시각 08:00 전이거나 그날 이미 보냈으면 끝
    kisa-sec-collect.sh        설치 목록 수집
    sftp                       .part로 올린 뒤 이름을 바꿈
    실패하면 next_try를 적음   연결 실패는 10분 뒤, 그 밖은 1시간 뒤

관제 노드 (09:00 정기 점검)
  upload.load                  kisa-이름/in/kisa-sec-inventory.tsv를 읽음
  batch.scan_all               위 점검과 같음
```

## 지키는 규칙

시험이 검사하는 것입니다.

- 모듈은 같은 단이나 아래 단만 가져옵니다. 서로 돌아가며 가져오지 않습니다.
- 기초 층은 기초 층만 가져옵니다.
- 바깥과 통신하는 라이브러리는 정해진 모듈에서만 씁니다: `httpx`는 `feeds/http.py`와 `grype.py`, `smtplib`은 `notify/smtp.py`.
- 다른 프로그램을 실행하는 것은 `grype.py`(Grype)와 `inventory.py`(수집 스크립트)뿐입니다. `notify/command.py`는 `subprocess`를 인자 따옴표 처리(`list2cmdline`)에만 씁니다. `cli.py`는 결과 화면을 열 때 `webbrowser`를 씁니다.
- 진입점 표와 코드 지도에 적은 파일과 함수가 실제로 있습니다. 모든 Python 파일이 코드 지도에 있습니다.

시험이 검사하지 않지만 지키는 것입니다.

- 판정 층은 네트워크, DB, 현재 시각을 직접 읽지 않습니다. 같은 입력이면 같은 결과가 나옵니다.
- 수집 스크립트는 판정하지 않습니다. 설치 목록만 만듭니다.
- 관제 노드에서 시스템을 바꾸는 일(계정, sshd 설정, 정기 점검 등록)은 스크립트와 명령으로 보여 주고, 실행은 사람이 합니다. 보내는 쪽의 `--setup`은 그 계정의 키와 예약 실행(사용자 타이머, cron, 작업 스케줄러)을 직접 만듭니다.
- 관제 노드의 설정, 비밀번호, 알림 기록, 결과는 `data/` 폴더에 두고 저장소에 올리지 않습니다. 보내는 쪽의 키와 설정은 그 계정의 홈 폴더에, 올라온 결과는 업로드 폴더에 있습니다.

## 어디를 고치나

| 하려는 일 | 고칠 곳 |
|---|---|
| 새 제품을 비교 | `src/kisa_secmatch/data/products.toml`. 버전 형식이 특이하면 `versions.py` |
| 새 Linux 배포판을 수집 | `collector/linux/kisa-sec-collect.sh`, `tests/integration/test_linux_collector.py` |
| 새 Linux 배포판의 버전을 비교 | `judge/linux_packages.py`. 공식 자료와 대조한 뒤에 넣음 |
| 새 자료를 받기 | `feeds/`에 파일을 더하고 `scan.py`의 `fetch_sources`에 연결 |
| 결과 화면 | `report.py`, `templates/` |
| 알림을 보내는 조건 | `notify/changes.py`의 `compare` |
| 알림 문구 | `notify/message.py` |
| 관제 노드 준비 스크립트 | `upload/linux.py`, `upload/windows.py` |
| 보내는 때와 재시도 | `collector/linux/kisa-sec-send.sh`, `collector/windows/kisa-sec-send.ps1` |
| 새 Python 파일을 더함 | 이 문서의 층 표, 코드 지도, 의존 목록 |
| 버전을 올림 | `CHANGELOG.md`에 절을 쓰고 `cz bump`. 버전을 적어 둔 곳(Python 코드, 스크립트 네 개, 예시 세 개, 잠금 파일)이 같은지 `test_version.py`가 확인 ([CONTRIBUTING.md](CONTRIBUTING.md)의 "버전") |
| 옛 수집 스크립트의 결과가 틀리는 버그를 고침 | `upload/__init__.py`의 `MIN_COLLECTOR`를 올리고 `CHANGELOG.md`에 적음 |
| 명령이나 옵션의 이름을 바꿈 | `README.md`, `guide/`의 명령 (`test_guides.py`가 확인) |
| 화면에 나오는 문구나 종료 코드를 바꿈 | `guide/deploy.md`의 "기대하는 결과", `guide/cli.md`의 종료 코드 표 |
| 적용 순서가 달라지는 기능을 더함 | `guide/deploy.md`의 단계와 되돌리기 표 |
| 지원 OS를 더함 | `guide/os.md`의 전체 표와 `README.md`의 요약 표(두 표가 맞는지 `test_guides.py`가 확인), 배포판 시험 |
| 구조나 판정 경로가 바뀜 | `scripts/make_figures.py`를 고쳐 그림을 다시 만듦 |
