# Домашнее задание к занятию «Уязвимости и атаки на информационные системы» — «Горячев Павел»

---

## Задание 1

### Стенд и методика сканирования

- **Атакуемая ВМ:** Metasploitable2-Linux, запущена в VirtualBox.
- **IP-адрес ВМ:** `192.168.56.101`
- **Инструмент:** Nmap 7.80.
- **Команда полного сканирования TCP-портов с определением версий служб:**

```bash
nmap -sV -p- -T4 -Pn 192.168.56.101
```

Полный вывод сканирования:

![Полное сканирование Metasploitable2](img/13-01/nmap_full.png)

### Какие сетевые службы разрешены

В результате полного TCP-сканирования найдено **30 открытых TCP-портов**. Nmap определил следующие службы и версии:

| Порт | Служба | Версия / описание |
|---|---|---|
| 21/tcp | ftp | vsftpd 2.3.4 |
| 22/tcp | ssh | OpenSSH 4.7p1 Debian 8ubuntu1 (protocol 2.0) |
| 23/tcp | telnet | Linux telnetd |
| 25/tcp | smtp | Postfix smtpd |
| 53/tcp | domain | ISC BIND 9.4.2 |
| 80/tcp | http | Apache httpd 2.2.8 ((Ubuntu) DAV/2) |
| 111/tcp | rpcbind | 2 (RPC #100000) |
| 139/tcp | netbios-ssn | Samba smbd 3.X–4.X (workgroup: WORKGROUP) |
| 445/tcp | netbios-ssn | Samba smbd 3.X–4.X (workgroup: WORKGROUP) |
| 512/tcp | exec | netkit-rsh rexecd |
| 513/tcp | login | rlogin |
| 514/tcp | — | tcpwrapped |
| 1099/tcp | java-rmi | GNU Classpath grmiregistry |
| 1524/tcp | bindshell | Metasploitable root shell |
| 2049/tcp | nfs | 2–4 (RPC #100003) |
| 2121/tcp | ftp | ProFTPD 1.3.1 |
| 3306/tcp | mysql | MySQL 5.0.51a-3ubuntu5 |
| 3632/tcp | distccd | distccd v1 ((GNU) 4.2.4 (Ubuntu 4.2.4-1ubuntu4)) |
| 5432/tcp | postgresql | PostgreSQL DB 8.3.0–8.3.7 |
| 5900/tcp | vnc | VNC (protocol 3.3) |
| 6000/tcp | X11 | доступ запрещён (access denied) |
| 6667/tcp | irc | UnrealIRCd |
| 6697/tcp | irc | UnrealIRCd |
| 8009/tcp | ajp13 | Apache Jserv (Protocol v1.3) |
| 8180/tcp | http | Apache Tomcat/Coyote JSP engine 1.1 |
| 8787/tcp | drb | Ruby DRb RMI (Ruby 1.8) |
| 34551/tcp | mountd | 1–3 (RPC #100005) |
| 34556/tcp | status | 1 (RPC #100024) |
| 52354/tcp | nlockmgr | 1–4 (RPC #100021) |
| 57895/tcp | java-rmi | GNU Classpath grmiregistry |

Дополнительно UDP-сканированием популярных портов и выбранных UDP-служб обнаружены открытые порты `53/udp` (DNS), `111/udp` (rpcbind), `137/udp` (NetBIOS name service) и `2049/udp` (NFS).

### Обнаруженные уязвимости

Для образа Metasploitable 2 характерен ряд намеренно оставленных уязвимостей. По найденным версиям служб и результатам поиска на Exploit-DB можно выделить следующие:

1. **vsftpd 2.3.4 — backdoor command execution (порт 21/tcp).**
   В дистрибутив vsftpd 2.3.4 был внедрён бэкдор: при подключении к FTP с определённой последовательностью в имени пользователя запускается shell на порту 6200. Позволяет выполнить команды на сервере удалённо.
   - Exploit-DB: [EDB-17491 — vsftpd 2.3.4 Backdoor Command Execution](https://www.exploit-db.com/exploits/17491)

2. **Samba 3.0.20-Debian — Username map script command execution (порты 139/tcp, 445/tcp).**
   Nmap определил Samba как `Samba smbd 3.X–4.X`; проверка на ВМ (`smbd --version`) показала точную версию `3.0.20-Debian`. В Samba 3.0.20–3.0.25rc3 при включённой опции `username map script` имя пользователя передаётся в shell без должной фильтрации метасимволов. Это позволяет выполнить произвольные команды без аутентификации.
   - Exploit-DB: [EDB-16320 — Samba 3.0.20 < 3.0.25rc3 Username map script Command Execution](https://www.exploit-db.com/exploits/16320)

3. **UnrealIRCd 3.2.8.1 — backdoor command execution (порты 6667/tcp, 6697/tcp).**
   В исходный архив UnrealIRCd 3.2.8.1 был добавлен бэкдор, позволяющий выполнить команду на сервере по специальной строке протокола IRC (`AB;...`).
   - Exploit-DB: [EDB-16922 — UnrealIRCd 3.2.8.1 Backdoor Command Execution](https://www.exploit-db.com/exploits/16922)

Дополнительно обращает на себя внимание порт `1524/tcp`: служба определена Nmap как **«Metasploitable root shell»**. Это фактически готовый root-shell, доступный по сети без эксплуатации отдельной уязвимости. Также потенциально опасны Telnet (23/tcp), VNC (5900/tcp), distccd (3632/tcp), X11 (6000/tcp), открытые RPC/NFS-службы и устаревшие версии MySQL/PostgreSQL/Apache.

---

## Задание 2

### Сканирование в режимах SYN, FIN, Xmas и UDP

Для наглядного сравнения использовались открытые порты `22/tcp`, `80/tcp`, `3306/tcp` и заведомо закрытый порт `4444/tcp`. Для UDP проверялись порты `53`, `67`, `111`, `137`, `161`, `2049`.

Выполненные команды:

```bash
nmap -sS -Pn -n -p 22,80,3306,4444 --reason 192.168.56.101
nmap -sF -Pn -n -p 22,80,3306,4444 --reason 192.168.56.101
nmap -sX -Pn -n -p 22,80,3306,4444 --reason 192.168.56.101
nmap -sU -Pn -n -p 53,67,111,137,161,2049 --max-retries 1 --reason 192.168.56.101
```

Результаты Nmap:

![Результаты сканирования в режимах SYN, FIN, Xmas и UDP](img/13-01/nmap_modes.png)

Трафик каждого сканирования был записан в pcap-файлы и открыт в Wireshark. Исходные захваты: [syn.pcap](pcap/13-01/syn.pcap), [fin.pcap](pcap/13-01/fin.pcap), [xmas.pcap](pcap/13-01/xmas.pcap), [udp.pcap](pcap/13-01/udp.pcap).

### SYN-сканирование (`-sS`)

Nmap отправляет TCP-пакет с установленным только флагом **SYN**, не завершая полное TCP-соединение. Это так называемое «полуоткрытое» сканирование.

- **Открытый порт:** сервер отвечает `SYN, ACK`. Nmap помечает порт как `open` и отправляет `RST`, чтобы разорвать полуоткрытое соединение, не отправляя `ACK`. Полное TCP-рукопожатие не устанавливается.
- **Закрытый порт:** сервер отвечает `RST, ACK`, Nmap помечает порт как `closed`.

В захвате видны `SYN` к портам `22`, `80`, `3306`, `4444`; для `22`, `80`, `3306` сервер ответил `SYN, ACK`, после чего сканер отправил `RST`. Для закрытого `4444` сервер сразу вернул `RST, ACK`.

![Wireshark: SYN-сканирование](img/13-01/wireshark_syn.png)

### FIN-сканирование (`-sF`)

Nmap отправляет TCP-сегмент только с флагом **FIN** (без `SYN` и `ACK`).

- **Открытый порт:** по RFC такой неожиданный `FIN` для открытого порта игнорируется — сервер **не отвечает**. Nmap записывает состояние `open|filtered`, потому что не может отличить открытый порт от фильтруемого.
- **Закрытый порт:** закрытый порт отвечает `RST, ACK`, поэтому Nmap уверенно определяет его как `closed`.

В захвате: `FIN` к `22`, `80`, `3306`, `4444`; единственный ответ — `RST, ACK` от `4444`, остальные порты не ответили.

![Wireshark: FIN-сканирование](img/13-01/wireshark_fin.png)

### Xmas-сканирование (`-sX`)

Nmap отправляет TCP-сегмент с одновременно установленными флагами **FIN, PSH, URG** («рождественская ёлка»).

- **Открытый порт:** игнорирует такой пакет и не отвечает; Nmap получает `open|filtered`.
- **Закрытый порт:** отвечает `RST, ACK`; Nmap получает `closed`.

В Wireshark видны пакеты с флагами `[FIN, PSH, URG]` к портам `22`, `80`, `3306`, `4444`. Ответ `RST, ACK` пришёл только от закрытого порта `4444`.

![Wireshark: Xmas-сканирование](img/13-01/wireshark_xmas.png)

### UDP-сканирование (`-sU`)

Nmap отправляет UDP-дейтаграммы (пустые или с полезной нагрузкой, характерной для конкретной службы).

- **Открытый UDP-порт:** если служба обрабатывает запрос, она возвращает **UDP-ответ**. В нашем сканировании ответили `53/udp` (DNS), `111/udp` (rpcbind), `137/udp` (NetBIOS name service) и `2049/udp` (NFS).
- **Закрытый UDP-порт:** узел возвращает **ICMP Destination Unreachable, Code 3 (Port Unreachable)** — это видно для портов `67/udp` и `161/udp`.
- **Нет ответа:** порт остаётся в состоянии `open|filtered`; UDP-сканирование медленнее и менее надёжно, поэтому многие порты из верхних 50 остались `open|filtered`.

![Wireshark: UDP-сканирование](img/13-01/wireshark_udp.png)

### Сводное сравнение

| Режим | Что отправляет Nmap | Ответ открытого порта | Ответ закрытого порта | Как трактует Nmap |
|---|---|---|---|---|
| SYN (`-sS`) | TCP `SYN` | `SYN, ACK`, затем сканер сам шлёт `RST` | `RST, ACK` | `open` / `closed` |
| FIN (`-sF`) | TCP `FIN` | нет ответа | `RST, ACK` | `open\|filtered` / `closed` |
| Xmas (`-sX`) | TCP `FIN, PSH, URG` | нет ответа | `RST, ACK` | `open\|filtered` / `closed` |
| UDP (`-sU`) | UDP-дейтаграмма/проба | UDP-ответ службы | ICMP Port Unreachable (type 3, code 3) | `open` / `closed` / `open\|filtered` |

**Вывод:** SYN-сканирование является наиболее информативным и быстрым среди TCP-режимов: оно позволяет отличить открытые порты от закрытых, не устанавливая полное соединение (и в ряде настроек — менее заметно в логах приложений). FIN и Xmas-сканирования работают по схожему принципу: открытые порты молчат, закрытые отвечают `RST, ACK`, поэтому их результат менее однозначен (`open|filtered`). UDP-сканирование отличается тем, что ориентируется на UDP-ответы приложений и ICMP Port Unreachable для закрытых портов, и без ответа порт нельзя однозначно классифицировать.
