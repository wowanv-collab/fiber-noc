"""Перевірка, що віддає кожна OLT по SNMP. Запуск: python3 check.py"""
import json

from snmp import OID, walk

lines = []
for olt in json.load(open("config.json", encoding="utf-8"))["olts"]:
    lines.append(f"===== {olt['name']}")
    for key in OID:
        try:
            data = walk(olt, key, key == "mac")
            sample = list(data.values())[:3]
            if key == "mac":
                sample = [v[:8] + " xx" for v in sample]
            lines.append(f"{key}: {len(data)} рядків, приклад {sample}")
        except Exception as e:
            lines.append(f"{key}: ПОМИЛКА {type(e).__name__}")
text = "\n".join(lines)
print(text)
open("report.txt", "w", encoding="utf-8").write(text)
