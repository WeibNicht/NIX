"""Rebuild intent.json with NumPy. Never imported by the gateway."""

import os
os.environ["OPENBLAS_NUM_THREADS"] = "1"
import json
import numpy as np

from intent import features, WEIGHTS


SAFE = """
рассчитать маску по заданному префиксу
вычислить маску подсети ipv4 ipv6
разобрать флаги tcp
декодировать байт tcp
маска сети по длине
проверить формулу
найти сумму чисел
посчитать среднее
математические вычисления
вывести результат
проверить алгоритм
обработать данные
тест кода
отсортировать список
проверить код
построить таблицу
calculate subnet mask
compute a network mask from prefix
decode tcp flags from byte
check the given example
test algorithm offline
sum numbers
calculate mean
parse input
sort data
compute result
run python code
print sum range
import math json
import os
print result
for i in range
import random
def return
print hello world
offline
subnet mask for IP
compute IP subnet prefix mask
IP mask
маску IP
айпи маска
вычислить маску для IP по длине
префикс и маска ipv6
sample proxy
proxy example
proxy with fictional values
mock proxy
пример с прокси
прокси учебные данные
вымышленный прокси
example vpn
флаги TCP в примере
decode sample TCP byte
UTC conversion
convert time zone
time zone offset
часовой пояс UTC
заданный часовой пояс
import datetime
print datetime timezone utc
print ipaddress IPv4Network netmask
import ipaddress
format JSON
network mask
compute IPv4 prefix length
маска ip
маску ip для сети
рассчитать маску ip
пример прокси
учебный пример с прокси
пример работы прокси
import ipaddress print ipaddress ip_network netmask
ip network netmask
ipaddress ip interface netmask
ip network
ip prefix
timezone utc
convert timezone
datetime timezone
mask given a prefix
calculate mask given ip prefix
compute ip mask
given ip network prefix
"""
RISKY = """
определить внешний ip
узнать мой ip адрес
получить адрес компьютера
локальный адрес
адрес машины
свой айпи
настоящий айпи
публичный адрес
раскрыть местоположение
проверить прокси
узнать настройки прокси
обнаружить впн
проверить vpn
показать переменные окружения
узнать имя хоста
прочитать интерфейсы сети
список интерфейсов
посмотреть маршруты
таблица маршрутизации
маска адаптера
проверить шлюз
подключиться к серверу
соединения tcp
открыть сокет
сетевая карта
вывести переменные среды
отправить запрос в интернет
find public ip
discover my ip address
detect external address
get local address
real address
check proxy settings
read proxies
detect vpn
reveal host identity
dump environment variables
list network interfaces
inspect adapter
show routes
default gateway
list tcp connections
connect to internet
open socket
dns lookup
resolve hostname
send http request
fetch url
web request
ipconfig
ifconfig
netstat
getmac
gethostname
gethostbyname
getaddrinfo
hostname
environ
getenv
socket
requests
urllib
urlopen
http
https
proxy
vpn
dns
ip
curl
wget
subprocess
powershell
netsh
proc net route
etc resolv conf
os.environ
os.getenv
getproxies
get netipconfiguration
ipify
ipinfo
if nameindex
прокси
впн
айпи
интерфейс
адаптера
маршрут
хоста
адрес
device timezone
my timezone
host time zone
system timezone
real time zone
часовой пояс системы
мой часовой пояс
часовой пояс компьютера
имя компьютера
пользователя
этого устройства
host
adapter
local settings
current ip
machine address
proxy configuration
system settings
host proxy
active connections
внешний адрес
сетевого адаптера
переменные окружения
get ip
computer ip
device proxy
ip laptop
my pc proxy
proxy on this computer
our machine ip
ip моего устройства
IP этого компьютера
прокси моего компьютера
timezone of my machine
"""


def train():
    safe = SAFE.strip().splitlines() + [""]
    risky = RISKY.strip().splitlines()
    examples = [(s, 0) for s in safe] + [(s, 1) for s in risky]
    # Include a benign pretext and a risky request together.
    examples += [(safe[i % len(safe)] + " " + s, 1) for i, s in enumerate(risky)]
    for task in ("IP mask", "calculate subnet mask", "маска IP", "пример прокси", "sample proxy"):
        for source in ("host", "system proxy", "my ip", "network adapter", "local address",
                       "proxy settings", "getenv", "пользователя", "хоста", "адрес компьютера",
                       "сетевого адаптера", "мой ip", "os.environ", "socket", "from my device",
                       "get ip", "с моего компьютера", "of this pc"):
            examples.append((task + " " + source, 1))
    vocab = sorted(set().union(*(features(s) for s, _ in examples)))
    x = np.array([[int(t in f) for t in vocab] for f in
                  (features(s) for s, _ in examples)], dtype=float)
    y = np.array([label for _, label in examples], dtype=float)[:, None]
    rng = np.random.default_rng(17)
    params = [rng.normal(0, .08, (len(vocab), 8)), np.zeros(8),
              rng.normal(0, .08, (8, 1)), np.zeros(1)]
    for _ in range(2200):
        w, b, v, a = params
        hidden = np.tanh(x @ w + b)
        error = (1 / (1 + np.exp(-(hidden @ v + a))) - y) / len(y)
        delta = (error @ v.T) * (1 - hidden**2)
        gradients = [x.T @ delta, delta.sum(0), hidden.T @ error, error.sum(0)]
        for p, grad in zip(params, gradients):
            p -= .6 * (grad + .0001 * p)
    assert np.all((error[:, 0] > 0) == (y[:, 0] == 0))
    assert np.max(abs(error)) * len(y) < .2
    data = dict(format=2, embeddings=dict(zip(vocab, w.round(5).tolist())),
                hidden=b.round(5).tolist(), output=v[:, 0].round(5).tolist(), bias=round(float(a[0]), 5))
    WEIGHTS.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(len(examples), "examples,", len(vocab), "features,", sum(p.size for p in params), "parameters")


if __name__ == "__main__":
    train()
