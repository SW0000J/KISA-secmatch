# VM이 결과를 올리게 하기

VM과 PC가 매일 수집 결과를 관제 노드에 SFTP로 올립니다. 관제 노드는 VM에 접속하지 않고, VM에 들어갈 열쇠도 갖지 않습니다.

- VM마다 관제 노드에 업로드 전용 계정(`kisa-이름`)이 있습니다. 셸이 없고, 공개키로만 로그인하며, 키는 그 VM의 IP에서만 통합니다.
- 업로드 계정은 자기 폴더의 `in/`에 파일을 쓰고 이름을 바꾸는 것만 할 수 있습니다. 목록 보기, 읽기, 지우기, 링크 만들기, 시각 바꾸기는 막습니다. 다른 VM의 폴더는 보이지 않습니다.
- VM은 처음 접속할 때 묻지 않고, 관제 노드에서 받은 호스트 키와 맞을 때만 보냅니다.
- 도구는 관제 노드와 VM에서 실행할 명령과 스크립트를 보여 주기만 합니다. 시스템은 내용을 확인한 뒤 직접 바꿉니다.

보내는 쪽은 `sftp`만 있으면 되고 root나 관리자 권한이 필요 없습니다. Linux는 openssh-client(Rocky, CentOS는 openssh-clients) 패키지, Windows는 기본으로 들어 있는 `sftp.exe`를 씁니다. 관제 노드에는 OpenSSH 서버가 필요하며, Linux를 권장합니다. 확인한 OS와 버전은 [지원 OS](../README.md#지원-os)에 있습니다.

## 순서

관제 노드에서 한 번, VM마다 한 번, 다시 관제 노드에서 한 번 합니다.

```shell
# 1) 관제 노드 준비 (처음 한 번). 스크립트를 저장해 내용을 확인한 뒤 관리자 권한으로 실행
uv run kisa-secmatch upload server -o data/server.sh
sudo sh data/server.sh
# Windows 관제 노드: upload server -o data\server.ps1 → 관리자 PowerShell에서
# powershell -NoProfile -ExecutionPolicy Bypass -File data\server.ps1

# 2) VM에서 실행할 명령 보기 (모든 VM에서 같음)
uv run kisa-secmatch upload hostkey --host 관제노드IP
```

3) VM마다 `collector/linux`의 스크립트 두 개(Windows PC는 `collector/windows`)를 한 폴더에 복사하고, 2)가 보여 준 명령을 보낼 계정으로 실행합니다. Linux는 root가 아니어도 됩니다.

```shell
sh kisa-sec-send.sh --setup 관제노드IP --host-key 'ssh-ed25519 AAAA...'
```

키와 설정을 만들고 10분마다 도는 예약 실행을 등록한 뒤, 관제 노드에 등록할 줄 하나를 출력합니다.

```text
web01 192.0.2.10 ssh-ed25519 AAAA...
```

이름은 컴퓨터 이름에서 가져옵니다. 영문 소문자로 시작하는 1~15자의 소문자, 숫자, `-`가 아니면 `--name`(Windows는 `-Name`)으로 정하라고 알립니다.

4) 출력된 줄을 관제 노드의 목록 파일(예: `data/vms.txt`, 형식은 [vms.example.txt](../shared/examples/vms.example.txt))에 모아 등록합니다. VM이 늘면 한 줄을 더하고 다시 실행합니다. 이미 있는 계정은 키, 주소, 권한만 다시 맞춥니다.

```shell
uv run kisa-secmatch upload add --list data/vms.txt -o data/add.sh
sudo sh data/add.sh
uv run kisa-secmatch upload list      # VM마다 마지막 업로드 시각, 크기, 수집 스크립트 버전, 컴퓨터 이름, 문제
```

등록 전에 VM이 먼저 보내 보면 거부되고 1시간 뒤 다시 보내므로, 등록하면 저절로 올라옵니다. 바로 보려면 VM에서 `--now`(Windows는 `-Now`)를 실행합니다.

이 도구는 VM에 접속하지 않으므로 3)을 대신 실행하지 못합니다. VM마다 접속해 실행하거나, 이미 쓰는 관리 도구(Ansible 등)로 한꺼번에 실행하세요. 키는 VM에서 처음 설정할 때 만들므로 VM 이미지에 넣지 마세요(복제한 VM이 같은 키를 쓰게 됨). 목록에 같은 키가 두 번 나오면 등록을 거부합니다.

## 보내는 때

예약 실행은 10분마다 스크립트를 부르고, 스크립트가 한국 시각으로 판단합니다(VM의 시간대와 관계없음).

| 경우 | 하는 일 |
|---|---|
| 08:00 전 | 보내지 않음 |
| 그날 이미 보냄 | 보내지 않음 |
| 연결하지 못함 (관제 노드가 꺼짐, 망 끊김) | 10분 뒤 다시 보냄. 그날 성공할 때까지 |
| 등록이 안 됨, 호스트 키가 다름, 관제 노드가 쓰기를 거부, 수집 실패 | 1시간 뒤 다시 보냄. 사람이 고치면 저절로 올라감 |

점검은 09:00이라 그 전에 여섯 번 시도할 수 있습니다. 09:00이 지나 올라온 결과는 다음 날 점검에 들어갑니다.

| | Linux | Windows |
|---|---|---|
| 예약 방식 | 로그아웃한 뒤에도 도는 systemd 사용자 타이머를 먼저 씀 (`loginctl enable-linger`가 필요하며, 권한이 없으면 관리자에게 부탁하라고 알림). 쓸 수 없으면 cron에 등록 | 작업 스케줄러에 본인 계정으로 등록. 로그온하지 않아도 돌고 창이 뜨지 않는 방식(비밀번호를 저장하지 않음)을 먼저 쓰고, 안 되면 로그온한 동안에만 돎. 노트북 배터리로도 돎 |
| 오래된 시스템 | systemd 229보다 오래되면(CentOS 7은 219) 타이머 설정을 다 알지 못해 cron을 씀 | |
| 방식 정하기 | `--schedule cron\|systemd\|none`. `none`은 앞서 넣은 예약 실행을 지움 | `-Schedule none`은 앞서 등록한 작업을 지움 |
| 키와 설정 | `~/.config/kisa-secmatch` | `%LOCALAPPDATA%\kisa-secmatch\send` |
| 기록 | `~/.local/state/kisa-secmatch/send.log` (최근 500줄) | 같은 폴더 |

- `--status`(Windows `-Status`)는 설정, 관제 노드에 등록할 줄, 최근 기록을 보여 주고, `--uninstall`(Windows `-Uninstall`)은 예약 실행과 키, 설정, 기록을 지웁니다.

| 종료 코드 | 뜻 |
|---|---|
| 0 | 보냄, 또는 아직 보낼 때가 아님 |
| 2 | 설정 문제 |
| 3 | 수집 실패 |
| 4 | 관제 노드에 연결하지 못함 |
| 5 | 등록이 안 됐거나 주소가 다름, 또는 호스트 키가 다름 |
| 6 | 연결은 됐지만 관제 노드가 파일을 거부함 (디스크, 권한) |

## 점검

```shell
uv run kisa-secmatch --uploads /srv/kisa-upload --notify --no-open
```

- `kisa-이름` 폴더마다 `in/kisa-sec-inventory.tsv`를 읽습니다. 결과의 서버 이름은 관제 노드가 정한 VM 이름이고, 수집 결과 안의 컴퓨터 이름은 함께 보여 주기만 합니다.
- 등록한 지 하루가 지났는데 결과가 없거나, 읽을 권한이 없거나, 10MB보다 크거나 형식이 틀린 파일은 "읽지 못한 수집 결과"로 알립니다. 등록이 틀려 한 번도 올라오지 않은 VM이 조용히 빠지지 않게 합니다.
- 3일 넘게 새 결과가 올라오지 않거나, 업로드 폴더에 다른 파일이 생기면 알립니다. 업로드 계정은 파일 시각을 바꿀 수 없어 파일 시각을 업로드 시각으로 믿습니다.
- 같은 VM 이름으로 올라온 결과의 컴퓨터 이름이 지난 알림 때와 다르면 알립니다(업로드 키를 다른 컴퓨터에 옮긴 경우).
- `--inventory`와 함께 쓸 수 있습니다.

## 관제 노드에서 바뀌는 것

| | Linux | Windows |
|---|---|---|
| 계정 | VM마다 `kisa-이름`: 시스템 계정, 셸 없음, 비밀번호 로그인 불가(잠그지 않음), 비밀번호 사용 기간 없음 | VM마다 로컬 계정: 아무도 모르는 임의 비밀번호(저장하지 않음), 사용 기간 없음 |
| 그룹 | `kisa-upload`(업로드 계정), `kisa-read`(점검 계정이 읽음. 넣은 뒤 다시 로그인해야 함) | `kisa-upload`. 점검 계정에는 폴더 읽기 권한을 직접 줌 |
| 폴더 | `/srv/kisa-upload/kisa-이름/in` | `C:\ProgramData\kisa-upload\kisa-이름\in` |
| 공개키 | `/etc/ssh/kisa-upload/kisa-이름` (`restrict,from="IP"`) | `C:\ProgramData\ssh\kisa-upload\kisa-이름` |
| sshd 설정 | `sshd_config.d/00-kisa-upload.conf`(Include가 없는 Rocky 8 등은 `sshd_config` 끝)의 `Match Group kisa-upload`. 적용 전에 `sshd -t`로 확인하고, 틀리면 되돌림 | OpenSSH 서버를 설치하고 `sshd_config` 끝에 같은 Match 블록을 둠 |
| 그 밖 | 다른 설정 때문에 가둠이나 SFTP 전용이 빠지지 않았는지 등록할 때 계정마다 확인하고, 확인한 뒤에 공개키를 둠 | sshd를 이 용도로 새로 켰으면(설치되지 않았거나 한 번도 켜지 않은 상태) 업로드 계정만 로그인하게 하고(`AllowGroups`, 비밀번호 로그인 끔), 방화벽은 등록한 VM 주소만 받게 함. 이미 쓰던 sshd면 바꾸지 않고 알리기만 함. sshd가 새 설정을 거부하면 되돌림 |

`upload remove 이름`은 계정과 공개키를 지우고, 올라온 파일은 `removed` 폴더로 옮깁니다. Windows는 방금 SSH로 접속한 계정의 사용자 프로필을 sshd가 잡고 있으면 프로필 폴더(`C:\Users\kisa-이름`)가 남을 수 있습니다. 다른 SSH 접속이 끊기지 않게 sshd를 재시작하지 않고 알리기만 하므로, 나중에 시스템 속성의 사용자 프로필에서 지우세요. 계정 생성처럼 시스템을 바꾸는 일이라 모두 스크립트로 보여 주고, 실행은 관리자가 합니다.

- VM에서 관제 노드로 TCP 22번 연결이 되어야 합니다. 관제 노드의 방화벽(Linux의 ufw, firewalld 등)은 직접 여세요.
- 관제 노드가 보는 VM 주소가 VM의 IP와 다르면(NAT) 거부됩니다. 관제 노드의 sshd 기록에서 접속 주소를 확인해 목록의 주소를 고치세요. 여러 VM이 주소 하나를 함께 쓰면 대역(`192.0.2.0/24`)으로 적습니다.
- 디스크를 채우는 것은 sshd 설정만으로 막지 못합니다. `/srv/kisa-upload`를 별도 파일시스템에 두거나 업로드 계정에 디스크 할당량(quota)을 거세요. 루트 파일시스템에 있으면 준비 스크립트가 알립니다. Windows는 FSRM 할당량이나 별도 드라이브를 쓰세요.
- 주소는 IP 하나나 대역만 받습니다. 대역은 IPv4 /16, IPv6 /48보다 넓을 수 없습니다. IPv6의 `%`(scope id)는 받지 않습니다.
- 같은 이름의 계정(예: `kisa-admin`)이 이미 있고 이 도구가 만든 것이 아니면 등록과 삭제를 거부합니다.
- SELinux가 켜진(enforcing) Rocky 9 관제 노드에서 업로드가 되는 것을 실제 가상 머신(Rocky 9.9 클라우드 이미지)으로 확인했습니다. 기본 정책, 기본 로그인 매핑, 22번 포트 조건입니다. SELinux 설정을 바꾸지 않아도 되고 거부 기록이 남지 않았습니다. `/srv/kisa-upload`에 새 파일시스템을 마운트한 경우도 그대로 올라가지만 폴더에 SELinux 문맥이 없으므로(`unlabeled_t`) `sudo restorecon -R /srv/kisa-upload`로 기본 문맥을 붙이기를 권합니다(붙인 뒤에도 올라가는 것을 확인함). Rocky 8, 직접 고친 정책, 로그인 매핑을 바꾼 서버(`user_u` 등)는 확인하지 않았습니다.
- 업로드 키(`upload_key`), VM 목록(`vms*.txt`), `known_hosts`는 저장소에 올라가지 않게 `.gitignore`와 pre-commit 검사가 막습니다. 만든 스크립트에도 표식을 넣어 커밋을 막습니다. 예시 목록에는 문서용 주소(192.0.2.0/24 등)만 넣을 수 있습니다.

[← README로](../README.md)
