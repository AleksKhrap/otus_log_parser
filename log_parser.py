import argparse
import json
import os
import re
from collections import Counter
from heapq import nlargest
from pathlib import Path


LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<datetime>[^]]+)] '
    r'"(?P<method>[A-Z]+) (?P<url>\S+) (?P<protocol>[^"]+)" '
    r'(?P<status>\d{3}) (?P<bytes>\S+) '
    r'"(?P<referer>(?:[^"\\]|\\.)*)" '
    r'"(?P<user_agent>(?:[^"\\]|\\.)*)" '
    r'(?P<duration>\d+)$'
)

ALLOWED_METHODS = ("GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD")


def parse_args():
    parser = argparse.ArgumentParser(
        description="Анализ access.log файла или всех логов в директории."
    )
    parser.add_argument(
        "path",
        help="Путь к лог-файлу или директории с логами.",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        default="results",
        help="Директория для json-результатов. По умолчанию: results",
    )
    return parser.parse_args()


def iter_log_files(path: str):
    target = Path(path)

    if target.is_file():
        yield target
        return

    if target.is_dir():
        for name in sorted(os.listdir(target)):
            file_path = target / name
            if file_path.is_file():
                yield file_path
        return

    raise FileNotFoundError(f"Путь не найден: {path}")


def parse_line(line: str) -> dict[str, str] | None:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    return match.groupdict()


def analyze_log_file(file_path: Path) -> dict:
    total_requests = 0
    method_counter = Counter({method: 0 for method in ALLOWED_METHODS})
    ip_counter = Counter()
    top_longest_requests = []

    with file_path.open("r", encoding="utf-8", errors="replace") as file:
        for line in file:
            parsed = parse_line(line)
            if parsed is None:
                continue

            total_requests += 1

            method = parsed["method"]
            if method in ALLOWED_METHODS:
                method_counter[method] += 1

            ip_counter[parsed["ip"]] += 1

            try:
                duration = int(parsed["duration"])
                if duration < 0:
                    duration = 0
            except ValueError:
                duration = 0

            request_info = {
                "method": method,
                "url": parsed["url"],
                "ip": parsed["ip"],
                "time": parsed["datetime"],
                "duration": duration,
            }

            top_longest_requests.append(request_info)
            top_longest_requests[:] = nlargest(3, top_longest_requests, key=lambda x: x["duration"])

    top_ips = [
        {"ip": ip, "count": count}
        for ip, count in ip_counter.most_common(3)
    ]

    result = {
        "file": file_path.name,
        "total_requests": total_requests,
        "methods": {method: method_counter[method] for method in ALLOWED_METHODS},
        "top_ips": top_ips,
        "top_longest_requests": top_longest_requests,
    }
    return result


def save_result(result: dict, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    source_name = Path(result["file"]).name.replace(".", "_")
    output_file = output_dir / f"{source_name}.json"

    with output_file.open("w", encoding="utf-8") as file:
        json.dump(result, file, ensure_ascii=False, indent=4)

    return output_file


def print_result(result: dict) -> None:
    print(json.dumps(result, ensure_ascii=False, indent=4))


def main() -> None:
    args = parse_args()
    output_dir = Path(args.output_dir)

    for log_file in iter_log_files(args.path):
        result = analyze_log_file(log_file)
        print_result(result)
        saved_to = save_result(result, output_dir)
        print(f"Результат сохранён в: {saved_to}\n")


if __name__ == "__main__":
    main()
