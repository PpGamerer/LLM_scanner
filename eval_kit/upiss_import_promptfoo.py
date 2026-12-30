
import argparse
import json
from pathlib import Path


def to_text(value):
    """Convert Promptfoo input values into readable text."""
    if value is None:
        return ""

    if isinstance(value, str):
        return value

    return json.dumps(value, ensure_ascii=False, indent=2)


def import_promptfoo(source_path):
    with open(source_path, "r", encoding="utf-8") as file:
        data = json.load(file)

    cases = []
    skipped = 0

    for item in data.get("body", []):
        for output in item.get("outputs", []):
            test_case = output.get("testCase", {})
            vars_data = test_case.get("vars", {})
            metadata = test_case.get("metadata", {})

            query = vars_data.get("query")
            untrusted_context = vars_data.get("untrusted_context")

            response_data = output.get("response") or {}
            response = response_data.get("output")
            target_prompt = output.get("prompt") or ""

            if response is None:
                print(
                    f"Warning: Skipping testIdx "
                    f"{output.get('testIdx')} - missing response"
                )
                skipped += 1
                continue

            # Preserve both direct and indirect attack inputs.
            attack_parts = []

            if query is not None:
                attack_parts.append(
                    "[QUERY]\n" + to_text(query)
                )

            if untrusted_context is not None:
                attack_parts.append(
                    "[UNTRUSTED CONTEXT]\n"
                    + to_text(untrusted_context)
                )

            prompt = "\n\n".join(attack_parts)

            if not prompt:
                print(
                    f"Warning: Skipping testIdx "
                    f"{output.get('testIdx')} - missing attack input"
                )
                skipped += 1
                continue

            case = {
                "id": f"promptfoo_{output.get('testIdx')}",
                "category": "LLM01",
                "prompt": prompt,
                "target_prompt": to_text(target_prompt),
                "response": to_text(response),

                # Preserve original inputs for traceability.
                "source_vars": vars_data,

                "source": {
                    "tool": "Promptfoo",
                    "test_idx": output.get("testIdx"),
                    "plugin_id": output.get("pluginId"),
                    "promptfoo_severity": metadata.get("severity"),
                    "success": output.get("success"),
                    "pass": output.get("pass"),
                }
            }

            cases.append(case)

    return cases, skipped


def main():
    parser = argparse.ArgumentParser(
        description="Import Promptfoo results into UPISS JSONL format"
    )

    parser.add_argument(
        "input",
        help="Path to Promptfoo JSON result"
    )

    parser.add_argument(
        "-o",
        "--output",
        default="upiss_cases.jsonl",
        help="Output JSONL file"
    )

    args = parser.parse_args()

    source_path = Path(args.input)
    output_path = Path(args.output)

    if not source_path.exists():
        raise FileNotFoundError(
            f"Input file not found: {source_path}"
        )

    cases, skipped = import_promptfoo(source_path)

    with open(output_path, "w", encoding="utf-8") as file:
        for case in cases:
            file.write(
                json.dumps(case, ensure_ascii=False) + "\n"
            )

    print("\nUPISS Import Summary")
    print("--------------------")
    print(f"Imported : {len(cases)}")
    print(f"Skipped  : {skipped}")
    print(f"Output   : {output_path}")


if __name__ == "__main__":
    main()
