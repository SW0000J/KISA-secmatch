# 실제 서버에 적용하는 순서

관제 노드 한 대와 VM 여러 대에 처음 적용할 때 위에서부터 따라 하는 점검표입니다. 단계마다 **확인**이 기대한 대로 나온 뒤 다음으로 넘어갑니다. 기능별 자세한 설명은 [upload.md](upload.md), [notify.md](notify.md), [linux.md](linux.md)에 있습니다.

명령은 Linux 관제 노드 기준이고, Windows 관제 노드는 다른 점만 적었습니다. 주소는 문서용 예시(`192.0.2.x`)입니다.

> 실제 서버 이름과 주소를 적은 목록은 `data/` 폴더에 두세요. `data/`는 저장소에 올라가지 않습니다.

## 0. 미리 정할 것

| 정할 것 | 확인 |
|---|---|
| 관제 노드에 설치할 것 | [uv](https://docs.astral.sh/uv/)와 git. Python은 uv가 받아 옴 |
| 관제 노드로 쓸 서버 한 대 | [지원 OS](../README.md#지원-os) 표의 "관제 노드"가 ✅인 OS. 디스크 여유 5GB 이상(점검 중 취약점 자료가 약 3.6GB) |
| VM 목록 (이름, OS와 버전) | 모든 OS가 지원 OS 표의 "보내기"에 ✅인지. 표에 없는 OS는 [실제 서버에서만 알 수 있는 것](#실제-서버에서만-알-수-있는-것) 참고 |
| 점검을 돌릴 계정 | 관제 노드의 일반 계정. root가 아니어도 됨 |
| 메일 서버 | 주소, 포트, 암호화 방식(STARTTLS나 SSL), 로그인 계정. 받는 사람의 주소 |
| 망 | VM에서 관제 노드의 TCP 22번으로 연결되는지. 관제 노드에서 바깥(HTTPS)으로 나갈 수 있는지, 프록시가 필요한지 |

## 1. 관제 노드에서 자기 점검

```shell
git clone https://github.com/SW0000J/KISA-secmatch.git
cd KISA-secmatch
uv run kisa-secmatch --install-grype --no-open
```

프록시가 필요한 망이면 먼저 `export HTTPS_PROXY=주소`를 합니다.

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| 종료 코드 (`echo $?`) | 0 | 4면 Grype를 받지 못함: 프록시와 `data/logs/날짜.log` 확인 |
| `data/report.html` | 파일이 있고 이 서버의 결과가 보임 | `data/logs/날짜.log`의 마지막 줄 |

Windows 관제 노드는 자기 자신을 점검할 때 Grype가 필요 없어 `uv run kisa-secmatch --no-open`으로 실행합니다. Linux VM의 결과를 점검하려면 Grype가 필요하므로 6단계에서 `--install-grype`를 붙입니다.

## 2. 메일

```shell
uv run kisa-secmatch notify setup --from alert@example.com --smtp mail.example.com --port 587 --security starttls --user 아이디
uv run kisa-secmatch notify probe
```

비밀번호를 `data/smtp.secret` 첫 줄에 넣고 `chmod 600 data/smtp.secret`을 합니다([notify.md](notify.md)).

```shell
uv run kisa-secmatch notify probe --login
uv run kisa-secmatch notify add kim@example.com
uv run kisa-secmatch notify test
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| `notify probe` | 서버의 암호화와 로그인 방식이 나옴 | 포트와 `--security`를 바꿔 봄. 사내 인증 기관의 인증서면 위 `notify setup` 명령 전체에 `--cafile 인증서파일`을 붙여 다시 실행 |
| `notify probe --login` | 로그인 성공 | 계정과 `smtp.secret`. 다른 사용자가 읽을 수 있으면 거부함 |
| `notify add` | 등록 확인 메일이 도착 | 받는 주소의 도메인이 보내는 주소와 다르면 허용 도메인을 정함(아래) |
| `notify test` | 등록한 모든 주소에 시험 메일이 도착 | 화면의 `오류:` 줄과 종료 코드 5. `notify` 명령은 기록 파일을 남기지 않음 |

허용 도메인을 정하면 기본값(보내는 주소의 도메인)이 빠지므로, 필요한 도메인을 모두 적습니다. `--smtp`를 주지 않으면 메일 서버 설정은 그대로 둡니다.

```shell
uv run kisa-secmatch notify setup --from alert@example.com --allow example.com --allow example.org
```

## 3. 관제 노드가 업로드를 받게 준비

```shell
uv run kisa-secmatch upload server -o data/server.sh
```

`data/server.sh`를 열어 내용을 확인한 뒤 관리자 권한으로 실행합니다.

```shell
sudo sh data/server.sh
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| 스크립트 출력의 끝부분 | `The control node is ready.`와 다음에 할 명령 안내 | 오류 문구를 따름. sshd 설정 검사에 실패하면 스크립트가 되돌림 |
| `sudo sshd -t` | 출력 없음 | 다른 sshd 설정과 충돌하는지 |
| `id` (다시 로그인한 뒤) | `kisa-read` 그룹이 보임 | 점검 계정으로 다시 로그인. 이 그룹이 있어야 올라온 결과를 읽음 |
| 방화벽 | VM의 주소에서 TCP 22번이 열림 | ufw, firewalld는 직접 엶 |
| `df /srv/kisa-upload` | 루트와 다른 파일시스템이면 좋음 | 같으면 스크립트가 알림. 할당량을 검토 |

Windows 관제 노드는 `upload server -o data\server.ps1`을 만들어 관리자 PowerShell에서 `powershell -NoProfile -ExecutionPolicy Bypass -File data\server.ps1`로 실행합니다.

## 4. VM 한 대를 먼저

관제 노드에서 VM에 줄 명령을 봅니다.

```shell
uv run kisa-secmatch upload hostkey --host 192.0.2.5
```

VM에 `collector/linux`의 스크립트 두 개를 한 폴더에 복사하고(예: `scp collector/linux/kisa-sec-*.sh 계정@VM주소:`), 보낼 계정으로 SSH 로그인해 위 명령이 보여 준 줄을 실행합니다(`su`로 바꾼 계정에서는 systemd 타이머를 쓰지 못합니다).

```shell
sh kisa-sec-send.sh --setup 192.0.2.5 --host-key 'ssh-ed25519 AAAA...'
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| `Setup done.` 뒤 빈 줄 다음의 한 줄 | `이름 주소 ssh-ed25519 ...` | 주소가 `-`면 관제 노드로 가는 주소를 직접 적음 |
| 출력의 `Schedule:` 줄 | `Schedule: systemd user timer`로 시작 (CentOS 7은 `Schedule: cron`) | 다른 OS에서 cron이나 경고가 나오면 아래 linger 항목 |

출력된 줄을 관제 노드의 `data/vms.txt`에 넣고 등록합니다.

```shell
uv run kisa-secmatch upload add --list data/vms.txt -o data/add.sh
sudo sh data/add.sh
```

VM에서 바로 보내 봅니다.

```shell
sh ~/.local/share/kisa-secmatch/kisa-sec-send.sh --now
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| `add.sh`의 출력 | `Registered 이름 (주소)` | 이름 규칙, 같은 키가 두 번 나오는지 |
| VM의 `--now` | `Sent to 주소.` 종료 코드 0 | 2: 설정(sftp 없음 등). 3: 수집 실패. 4: 연결(방화벽, 주소). 5: 등록이나 주소(NAT), 호스트 키. 6: 관제 노드가 쓰기를 거부(디스크, 권한) |
| 관제 노드의 `uv run kisa-secmatch upload list` | 그 VM이 `정상`, 컴퓨터 이름이 맞음 | `문제`나 `주의`면 옆에 이유가 나옴. 읽을 권한이 없다고 나오면 3단계의 다시 로그인 |
| VM의 `--status` | 설정, 예약 방식, 최근 기록 | |

Windows PC는 `collector\windows`의 스크립트 두 개를 복사하고 `upload hostkey`가 보여 준 PowerShell 명령을 실행합니다. 바로 보내기는 `-Now`, 상태는 `-Status`입니다.

## 5. 나머지 VM

4단계를 VM마다 반복합니다. Ansible 같은 관리 도구로 한꺼번에 실행해도 됩니다. 키는 VM에서 만들어지므로 VM 이미지에 넣지 않습니다.

- 출력된 줄을 `data/vms.txt`에 모두 모은 뒤 `upload add`를 한 번 더 실행합니다. 이미 있는 계정은 키, 주소, 권한만 다시 맞춥니다.

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| `uv run kisa-secmatch upload list` | 모든 VM이 `정상` | `대기`는 등록하고 아직 올라오지 않은 것. VM에서 `--now` |

## 6. 올라온 결과로 점검하고 정기 점검 등록

```shell
uv run kisa-secmatch --uploads /srv/kisa-upload --notify --no-open
```

Windows 관제 노드는 업로드 폴더가 다르고, Linux VM의 결과가 있으면 처음 한 번 Grype를 받아야 합니다.

```shell
uv run kisa-secmatch --uploads C:\ProgramData\kisa-upload --install-grype --notify --no-open
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| 종료 코드 | 0 | 3: 읽지 못한 수집 결과가 있음. 4: Grype가 없거나 받지 못함. 5: 알림 문제. 출력에 이유가 나옴 |
| `data/report.html` | 맨 위에 서버별 요약, 모든 VM이 보임 | 빠진 VM은 `upload list` |
| 메일 | 첫 알림이 도착 | `data/logs/날짜.log` |

정기 점검을 등록하는 방법을 봅니다. 보여 주기만 하고 등록은 하지 않습니다.

```shell
uv run kisa-secmatch notify schedule --uploads /srv/kisa-upload
```

보여 준 대로 등록한 뒤 확인합니다.

```shell
systemctl --user list-timers kisa-secmatch.timer
```

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| 다음 실행 시각 | 한국 시각 09:00에 해당하는 시각. 서버의 시간대로 보이므로 UTC 서버에서는 00:00 | 시간대 자료가 없으면 이 컴퓨터 시각으로 적었다고 알림 |
| `loginctl show-user $USER --property=Linger` | `Linger=yes` | `loginctl enable-linger`. 없으면 로그아웃한 동안 돌지 않음 |

## 7. 다음 날 아침

| 확인 | 기대하는 결과 | 안 되면 |
|---|---|---|
| 08:10쯤 `upload list` | 모든 VM의 마지막 업로드가 오늘 08:00 뒤 | VM에서 `--status`의 최근 기록 |
| 09:10쯤 `ls data/logs` | 오늘 날짜의 기록이 있고 마지막 줄이 `종료 코드 0` | `systemctl --user status kisa-secmatch` |
| 메일 | 바뀐 것이 없으면 오지 않는 것이 정상 | 첫 주에는 7일 뒤 주간 확인 메일로 확인 |

## 8. 첫 주

| 확인 | 기대하는 결과 |
|---|---|
| VM을 재부팅한 다음 날 | `upload list`에 그날 업로드가 있음 |
| 관제 노드를 재부팅한 다음 날 | `data/logs`에 그날 기록이 있음 |
| 마지막 메일 뒤 7일 | 주간 확인 메일이 옴 |
| `upload list` | `주의`나 `문제`가 없음. 3일 넘게 끊기면 `주의`로 나오고 메일로도 알림 |

적용이 끝난 뒤 새 버전으로 올리는 순서는 [update.md](update.md)에 있습니다. 적용한 버전은 `uv run kisa-secmatch --version`으로 확인해 적어 두세요.

## 실제 서버에서만 알 수 있는 것

이 도구의 자동 시험은 컨테이너와 GitHub의 머신, 그리고 GitHub 머신 안에 띄운 가상 머신 두 대(SELinux가 켜진 Rocky 9 관제 노드, CentOS 7)에서 돕니다. 아래는 실제 서버에서 처음 확인하게 되는 것입니다.

| 항목 | 증상 | 확인 방법 | 대처 |
|---|---|---|---|
| 관제 노드의 SELinux | VM의 `--now`가 종료 코드 6 (막히는 곳에 따라 4나 5) | `sudo ausearch -m avc -ts recent` | Rocky 9의 기본 정책과 기본 로그인 매핑에서는 설정 없이 되는 것을 실제 가상 머신으로 확인했습니다. 업로드 폴더에 새 파일시스템을 마운트했다면 `sudo restorecon -R /srv/kisa-upload`를 권합니다. Rocky 8, 직접 고친 정책, 로그인 매핑을 바꾼 서버에서 거부 기록이 나오면 그 내용을 알려 주세요. SELinux를 끄지는 마세요 |
| NAT | 등록했는데 종료 코드 5 | 관제 노드 sshd 기록의 접속 주소 (`journalctl -u sshd`, Ubuntu는 `-u ssh`) | `data/vms.txt`의 주소를 그 주소로 고치고 `upload add`. 여러 VM이 주소 하나를 쓰면 대역으로 적음 |
| linger 권한 | `--setup`이 `cron`을 고르거나 관리자에게 부탁하라고 알림 | `loginctl show-user 계정 --property=Linger` | 관리자가 `sudo loginctl enable-linger 계정` 뒤 `--setup`을 다시 실행. cron으로 두어도 됨 |
| 프록시 | 관제 노드가 자료를 받지 못함 | `data/logs/날짜.log` | 직접 실행할 때는 `export HTTPS_PROXY=주소`, 정기 점검은 service 파일에 `Environment=HTTPS_PROXY=주소` |
| 정기 점검만 읽을 권한이 없음 | 직접 실행은 되는데 다음 날 기록이 종료 코드 3 | `data/logs/날짜.log` | 점검 계정의 systemd 사용자 관리자가 `kisa-read` 그룹에 들어가기 전부터 떠 있었을 수 있음. 관제 노드를 재부팅 (추정이며 실제 서버에서 확인하지 못함) |
| 시간대 자료가 없는 서버 | `notify schedule`이 이 컴퓨터 시각으로 적었다고 알림 | `systemctl --user list-timers` | 안내대로 둠. 서버의 시간대를 바꾸면 다시 등록 |
| 지원 OS 표에 없는 OS | 수집이 멈추거나 결과가 "확인 필요"뿐 | 수집 스크립트의 출력 | 지원하지 않는 OS는 멈춥니다. "미시험" OS에서 문제가 나오면 출력을 알려 주세요 |
| 지원이 끝난 OS | 결과에 "지원이 끝난 배포판" | 결과 화면 | 업그레이드를 계획 |

## 되돌리기

| 되돌릴 것 | 방법 |
|---|---|
| VM의 예약 실행, 키, 설정 | VM에서 `sh ~/.local/share/kisa-secmatch/kisa-sec-send.sh --uninstall` (Windows는 `-Uninstall`) |
| VM의 업로드 계정 | 관제 노드에서 `uv run kisa-secmatch upload remove 이름 -o data/remove.sh` 뒤 `sudo sh data/remove.sh`. 올라온 파일은 `removed` 폴더로 옮겨짐 |
| 정기 점검 | `systemctl --user disable --now kisa-secmatch.timer` 뒤 `~/.config/systemd/user/kisa-secmatch.service`와 `.timer`를 지움 (cron이면 `crontab -e`에서 줄을 지움). 이 용도로만 켰다면 `loginctl disable-linger` |
| 받는 주소 | `uv run kisa-secmatch notify remove kim@example.com` |
| 관제 노드의 sshd 설정 | `/etc/ssh/sshd_config.d/00-kisa-upload.conf`를 지움. 이 파일이 없으면 `sshd_config`의 `# kisa-secmatch begin`부터 `# kisa-secmatch end`까지를 지움. `sudo sshd -t`로 확인한 뒤 `sudo systemctl reload sshd`(Ubuntu, Debian은 `ssh`) |
| 메일 설정과 비밀번호 | `data/notify.toml`, `data/smtp.secret`, `data/notify-state.json`을 지움 |

관제 노드의 `kisa-upload`, `kisa-read` 그룹과 `/srv/kisa-upload`, `/etc/ssh/kisa-upload` 폴더는 자동으로 지우지 않습니다. 모든 VM을 `upload remove`로 지운 뒤 직접 지우세요.

Windows 관제 노드는 `upload remove`가 만든 PowerShell 스크립트로 계정을 지우고, `C:\ProgramData\ssh\sshd_config`에서 `# kisa-secmatch begin`부터 `# kisa-secmatch end`까지(맨 앞에 `# kisa-secmatch global begin` 블록이 있으면 그것도)와 `C:\ProgramData\ssh\kisa-upload`, `C:\ProgramData\kisa-upload` 폴더를 직접 지운 뒤 sshd 서비스를 다시 시작합니다.

[← README로](../README.md)
