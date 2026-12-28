# npvpn node

**npvpn node** — узел (node) для работы с [npvpn panel](https://github.com/npvpn/vpn-panel).  
Предназначен для развёртывания VPN-конфигураций на базе XRay-Core и оптимизирован под высокие нагрузки, многопоточность и масштабирование в продакшене.

---

## Возможности

- Работает как управляемый узел для **npvpn panel**

---

## Обновление с оригинальной ноды

Если нода была установлена из оригинального репозитория Marzban, переключить ее на `npvpn node` можно без переустановки:

1. Подключитесь к серверу, где установлена нода.

2. Откройте `docker-compose`:

```bash
marzban-node edit
```

3. В сервисе `marzban-node` укажите образ `npvpn/node:latest`:

```
services:
  marzban-node:
    image: npvpn/node:latest
    restart: always
    network_mode: host
    environment:
      SSL_CLIENT_CERT_FILE: "/var/lib/marzban-node/cert.pem"
      SERVICE_PORT: "62050"
      XRAY_API_PORT: "62051"
    volumes:
      - /var/lib/marzban:/var/lib/marzban
      - /var/lib/marzban-node:/var/lib/marzban-node
```

4. Загрузите новый образ:

```bash
docker pull npvpn/node:latest
```

5. Перезапустите ноду:

```bash
marzban-node restart
```
---

## Пилот одного TCP-маршрута через HAProxy

На REST-ноде оператор может выделить один TCP-вход и разрешённые VPN-инбаунды выходных нод. Панель управляет отдельным master/worker HAProxy через существующую mTLS-сессию. По умолчанию пилот выключен.

Сохраните локальную политику, например в `/var/lib/marzban-node/pilot-policy.json`:

```json
{
  "listen_address": "192.0.2.10",
  "listen_port": 18443,
  "targets": {
    "exit-a": {"address": "198.51.100.10", "port": 443, "exit_node_id": 12, "inbound_tag": "VLESS TCP A"},
    "exit-b": {"address": "198.51.100.11", "port": 443, "exit_node_id": 15, "inbound_tag": "VLESS TCP B"}
  }
}
```

Укажите локальный IPv4 входа, IPv4-адреса и порты выходов, их ID и теги инбаундов. Для адресов используйте IP-литералы. Политику загружает REST-сервис при старте. Передайте контейнеру `HAPROXY_PILOT_POLICY=/var/lib/marzban-node/pilot-policy.json`. Том `/var/lib/marzban-node` сохраняет журнал SQLite и подтверждённую конфигурацию. Для другого расположения задайте `HAPROXY_PILOT_STATE_DIR` на постоянном томе. Нода создаёт этот каталог с правами `0700`, владельцем должен быть пользователь процесса. HAProxy входит в Docker-образ. При установке без контейнера требуется HAProxy с master CLI и командой reload (проверено на 3.x) в PATH.

Если адрес занят внешним сервисом, панель показывает внешний слушатель. Для передачи управления прежний владелец должен освободить порт и исключить его повторный захват при рестарте. Изменение назначения и отключение дренируют уже открытые соединения. После рестарта нода сверяет журнал с текущим worker и восстанавливает подтверждённый маршрут, если его назначение по-прежнему разрешено политикой. Отображаемое состояние backend проверяет TCP-подключение к выходу. Работу VPN по выданной ссылке проверяет отдельная клиентская проба.

### Managed TCP routes (REST capability `managed_routes: 2`)

Set `HAPROXY_ROUTES_POLICY` to a mounted policy file, then restart the node. Choose the node's actual bind IPs and the TCP ports reserved for this installation. Each destination subnet has its own allowed exit ports. Example:

```json
{
  "listen_addresses": ["0.0.0.0"],
  "listen_port_ranges": [[32000, 32009]],
  "destinations": [
    {"network": "192.0.2.10/32", "port_ranges": [[8443, 8443], [32101, 32102]]},
    {"network": "192.0.2.11/32", "port_ranges": [[8443, 8443]]}
  ],
  "max_routes": 128
}
```

Mount the private durable directory `HAPROXY_ROUTES_STATE_DIR` (default
`/var/lib/marzban-node/haproxy-routes`). Each panel route ID has a separate revision,
SQLite operation journal, HAProxy master and control sockets. `max_routes` bounds the
number of durable route IDs, including disabled ones. Port changes require disabling
the route before enabling its new endpoint. Disable drains existing connections.
The optional v1 pilot has a separate policy, reserved endpoint and state directory.

Over the existing mutually authenticated REST session, POST
`/managed-routes/status` with `session_id` and the positive integer `route_id`.
An unused ID starts at revision zero. Adding `listen_address` and `listen_port`
observes that endpoint while the reported binding remains the confirmed one.
`xray` identifies a listener of this node's managed Xray child.
`external` and `unknown` require resolving the ownership before a handoff.

POST `/managed-routes/apply` with the same IDs, `operation_id` (UUID),
`expected_revision`, `listen_address`, `listen_port`, `enabled`, and
`destination` containing numeric IPv4 `address`, TCP `port`, `exit_node_id`,
and `inbound_tag`. Disable sends the confirmed binding and destination.
After an interrupted response, POST `/managed-routes/result` with
`session_id`, `route_id` and the original `operation_id`. Retry the identical
command if the ID is unknown. A pending result requires another observation.

A v2 node also reports `effective_inbound_tags` at the REST root (`null` means
all tags pass the local `INBOUNDS` filter). POST `/managed-routes/xray-listener`
with `session_id`, IPv4 `address`, TCP `port`, `inbound_tag` and an optional UUID
`client_id`. The boolean `listening` requires a matching inbound in the effective
configuration given to the current Xray child and a listening socket owned by that
child. The optional UUID is matched against the clients configured at process start.
HandlerService user changes after startup are outside this observation.

[Командный процесс и настройка агентов](https://github.com/npvpn/process) доступны участникам команды.
