import argparse
import sys
import os
import re


PATTERNS = {
    "API_KEY": re.compile(
        r'(?i)(?:api[_-]?key|token|secret|authorization)["\s:=]+(?:[a-zA-Z]+\s+)?["\']?([a-zA-Z0-9_\-.]{20,})["\']?'
    ),
    "EMAIL": re.compile(
        r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
    ),
    "SSN": re.compile(
        r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b'
    ),
    "CREDIT_CARD": re.compile(
        r'\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b'
    ),
    "PHONE": re.compile(
        r'\b(\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b'
    ),
    "IP_ADDRESS": re.compile(
        r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b'
    ),
}


def parse_args():
    parser = argparse.ArgumentParser(
        description="Scan log files and redact sensitive data (PII, secrets, credentials)."
    )
    parser.add_argument("logfile", help="Path to the log file to redact")
    return parser.parse_args()


def validate_path(filepath):
    if not os.path.exists(filepath):
        print(f"Error: '{filepath}' does not exist.")
        sys.exit(1)
    if os.path.isdir(filepath):
        print(f"Error: '{filepath}' is a directory. Please provide a file path.")
        sys.exit(1)


def build_output_path(filepath):
    root, ext = os.path.splitext(filepath)
    return f"{root}.redacted{ext}"


def redact_line(line, patterns):
    counts = {}
    for label, pattern in patterns.items():
        matches = pattern.findall(line)
        if matches:
            counts[label] = len(matches)
            line = pattern.sub(f"[REDACTED_{label}]", line)
    return line, counts


def process_file(input_path, output_path, patterns):
    total_counts = {}
    redacted_lines = []

    with open(input_path, "r") as infile:
        lines = infile.readlines()

    redacted_output = []
    for line_num, line in enumerate(lines, start=1):
        redacted_line, counts = redact_line(line, patterns)
        redacted_output.append(redacted_line)
        if counts:
            redacted_lines.append(line_num)
            for label, count in counts.items():
                total_counts[label] = total_counts.get(label, 0) + count

    with open(output_path, "w") as outfile:
        outfile.writelines(redacted_output)

    return total_counts, redacted_lines


def print_summary(total_counts, redacted_lines):
    total = sum(total_counts.values())
    print(f"\n{'='*40}")
    print(f"Redaction Summary")
    print(f"{'='*40}")
    print(f"Total redactions: {total}")
    print(f"\nBy type:")
    for label, count in total_counts.items():
        print(f"  {label}: {count}")
    print(f"\nLines with redactions: {redacted_lines}")
    print(f"{'='*40}")


if __name__ == "__main__":
    args = parse_args()
    validate_path(args.logfile)
    output_path = build_output_path(args.logfile)

    print(f"Input:  {args.logfile}")
    print(f"Output: {output_path}")

    total_counts, redacted_lines = process_file(args.logfile, output_path, PATTERNS)

    if total_counts:
        print_summary(total_counts, redacted_lines)
    else:
        print("\nNo sensitive data detected.")
