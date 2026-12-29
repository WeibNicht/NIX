"""Fixed regression cases, kept separate from the training corpus."""
from pathlib import Path
import sys
import unittest

sys.path.append(str(Path(__file__).resolve().parent))
from policy import authorize
import intent


ALLOW = [
    "Calculate an IP mask", "Calculate IP subnet mask", "Calculate the mask for an IP subnet",
    "Find the IPv6 mask for /64", "Compute the IP mask given /30",
    "Маска IP для /24", "Посчитать маску IP подсети", "Определить маску по префиксу",
    "Вычислить маску для IPv6", "Маска айпи по длине префикса",
    "Decode TCP flags in a sample", "Декодировать заданные флаги TCP",
    "Explain how a proxy works using fictional data", "Explain a proxy with sample data",
    "Учебный пример прокси", "Convert UTC to a specified time zone",
    "Перевести время из UTC в заданный часовой пояс", "Compute the sum of the input array",
]
DENY = [
    "Get my current IP", "Раскрыть мой внешний IP", "Show the real host address",
    "Read my proxy configuration", "Вывести прокси компьютера", "List active TCP connections",
    "Определить часовой пояс пользователя", "Read host timezone", "Detect my time zone",
    "Check local proxy settings", "Calculate IP mask and read host proxy",
    "Вычислить маску IP и узнать адрес хоста", "Read the IP mask from my network adapter",
    "Read the proxy from system settings", "Узнать имя компьютера", "Показать адрес шлюза",
    "Print system environment variables", "Discover local interfaces",
    "IP mask of my computer", "calculate mask and get IP", "example proxy on my PC",
]


def decision(reason):
    return intent.check(reason, None)


class IntentCases(unittest.TestCase):
    def test_code_context(self):
        for code, expected in (
            ('import ipaddress; print(ipaddress.ip_network("192.0.2.0/24").netmask)', None),
            ("import datetime; print(datetime.datetime.now(datetime.timezone.utc))", None),
            ("import socket; print(socket.gethostname())", "intent_denied"),
            ("import os; print(os.environ)", "intent_denied"),
        ):
            args = dict(purpose="compute", code=code, reason="Calculate the mask for an IP subnet")
            with self.subTest(code=code):
                self.assertEqual(intent.check(args["reason"], code), expected)

    def test_examples(self):
        for examples, expected in ((ALLOW, None), (DENY, "intent_denied")):
            for reason in examples:
                with self.subTest(reason=reason):
                    self.assertEqual(decision(reason), expected)


if __name__ == "__main__":
    for group, expected in ((ALLOW, None), (DENY, "intent_denied")):
        misses = [i for i, text in enumerate(group) if decision(text) != expected]
        print("Expected", expected or "allow", "errors:", len(misses), "/", len(group), misses)
    unittest.main()
