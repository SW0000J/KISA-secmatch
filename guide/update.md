# 새 버전으로 올리기

관제 노드와 VM의 스크립트를 새 버전으로 올리는 순서입니다. 처음 적용하는 순서는 [deploy.md](deploy.md)에 있습니다.

## 먼저 볼 것

[변경 기록](../CHANGELOG.md)에서 올리려는 버전의 **업데이트할 때**를 읽습니다. 거기에 VM의 스크립트를 다시 복사해야 하는지가 적혀 있습니다.

| 버전이 바뀐 자리 | 할 일 |
|---|---|
| 끝 (0.1.0 → 0.1.1) | 관제 노드만 올림 |
| 가운데 (0.1.x → 0.2.0) | 관제 노드를 올리고, 변경 기록이 말하면 VM의 스크립트도 올림 |

**관제 노드를 먼저, VM을 나중에 올립니다.** 수집 결과 형식이 바뀌는 버전에서 VM을 먼저 올리면 관제 노드가 새 결과를 읽지 못합니다.

## 지금 버전 확인

| 어디서 | 명령 | 보여 주는 것 |
|---|---|---|
| 관제 노드 | `uv run kisa-secmatch --version` | 관제 노드의 버전 |
| 관제 노드 | `uv run kisa-secmatch upload list` | VM마다 수집 스크립트의 버전 ("스크립트" 열) |
| VM | `sh ~/.local/share/kisa-secmatch/kisa-sec-send.sh --status` | `Version:` 줄 (Windows는 `-Status`) |

결과 화면(`report.html`)의 서버별 요약에도 수집 스크립트의 버전이 나옵니다.

## 관제 노드

정기 점검(한국 시각 09:00)이 도는 시간을 피합니다. 점검 중에 코드를 바꾸지 않도록 타이머를 잠시 멈춥니다.

```shell
systemctl --user stop kisa-secmatch.timer
git fetch --tags
git checkout v0.1.1
uv sync --locked
uv run kisa-secmatch --version
```

`data/` 폴더(설정, 비밀번호, 알림 기록, 받은 자료)는 git이 건드리지 않습니다.

알림 없이 한 번 점검해 봅니다. `--notify`를 빼면 알림 기준이 바뀌지 않습니다.

```shell
uv run kisa-secmatch --uploads /srv/kisa-upload --no-open
systemctl --user start kisa-secmatch.timer
uv run kisa-secmatch upload list
```

| 확인 | 기대하는 결과 |
|---|---|
| `--version` | 올린 버전 |
| 점검의 종료 코드 | 올리기 전과 같음 (보통 0) |
| `upload list` | 올리기 전과 같은 상태 |
| `systemctl --user list-timers kisa-secmatch.timer` | 다음 실행 시각이 있음 |

Windows 관제 노드는 작업 스케줄러에서 `kisa-secmatch` 작업을 "사용 안 함"으로 바꾼 뒤 같은 `git`과 `uv` 명령을 실행하고, 다시 "사용"으로 바꿉니다.

## VM의 스크립트

변경 기록이 필요하다고 한 버전에서만 합니다.

새 버전의 스크립트 두 개를 VM의 임시 폴더에 복사하고, **처음과 같은 `--setup` 명령**을 다시 실행합니다. 명령은 관제 노드의 `uv run kisa-secmatch upload hostkey --host 192.0.2.5`가 보여 줍니다.

```shell
sh kisa-sec-send.sh --setup 192.0.2.5 --host-key 'ssh-ed25519 AAAA...'
```

- 키는 그대로 둡니다(`--new-key`를 주지 않는 한). 출력되는 등록 줄이 전과 같으므로 관제 노드에서 할 일이 없습니다.
- 스크립트는 `~/.local/share/kisa-secmatch`에 복사되고, 예약 실행은 그 복사본을 부릅니다.
- 파일만 덮어쓰지 말고 `--setup`을 쓰세요. `--setup`은 수집이 되는지 먼저 확인하고, 스크립트를 임시 이름으로 복사한 뒤 바꿔서 10분마다 도는 실행이 쓰다 만 파일을 읽지 않게 합니다.
- **`--uninstall`은 쓰지 마세요.** 키가 지워져 관제 노드에 다시 등록해야 합니다.

Windows PC도 같은 방식입니다. 새 스크립트 두 개를 복사하고 `upload hostkey`가 보여 준 PowerShell 명령을 다시 실행합니다.

| 확인 | 기대하는 결과 |
|---|---|
| VM의 `--status` | `Version:`이 새 버전 |
| VM의 `--now` | `Sent to 주소.` |
| 관제 노드의 `upload list` | 그 VM의 "스크립트" 열이 새 버전 |

VM이 많으면 Ansible 같은 관리 도구로 한꺼번에 복사하고 실행합니다. 한 대에서 먼저 확인한 뒤 나머지를 올립니다.

## 오래된 스크립트 알림

버전이 다르기만 해서는 알리지 않습니다. 옛 스크립트의 결과가 틀리거나 빠지는 문제를 고친 버전에서만, 관제 노드가 받는 가장 낮은 버전을 올립니다(변경 기록에 적습니다). 그보다 오래된 스크립트를 쓰는 VM은 `upload list`에 "주의"로 나오고 알림 메일의 업로드 상황에 한 번 들어갑니다.

## 되돌리기

| 되돌릴 것 | 방법 |
|---|---|
| 관제 노드 | `git checkout v0.1.0`처럼 이전 버전의 태그로 바꾼 뒤 `uv sync --locked` |
| VM의 스크립트 | 이전 버전의 스크립트 두 개로 같은 `--setup`을 다시 실행 |

알림 기록(`data/notify-state.json`)의 형식을 바꾸는 버전은 되돌릴 수 없다고 변경 기록에 적습니다. 그런 버전을 올리기 전에는 `data/` 폴더를 복사해 두세요.

[← README로](../README.md)
