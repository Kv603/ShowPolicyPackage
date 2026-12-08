"""Export enabled Access Control rules from a Show Package export to Excel."""

import argparse
import sys
from functools import partial
from pathlib import Path

from show_package_archive import iter_access_layers
from show_package_json import read_export_json
from show_package_layer_notes import LayerReview
from show_package_rule_notes import reference_uid
from show_package_rule_rows import COLUMNS, DATE_COLUMNS, rule_row


def export(args, output):
    from tqdm import tqdm
    from show_package_workbook import workbook_output

    def diagnostic(message, prefix=""):
        tqdm.write(prefix + message, file=sys.stderr)

    written = disabled = invalid = 0
    roots = iter_access_layers(args.input, extracted=True, defer_inline=True, json_warning=diagnostic,
                               json_reader=partial(read_export_json, warn=diagnostic))
    with workbook_output(output, args.xlsm, COLUMNS, date_columns=DATE_COLUMNS) as book:
        def write_layer(layer):
            nonlocal written, disabled, invalid
            layer_written = 0
            review = LayerReview(layer)
            with tqdm(total=len(layer.rules), desc=f"{layer.package} / {layer.name}", file=sys.stderr,
                      disable=not args.progress, ascii=True, unit="rule",
                      bar_format="{desc} |{bar:18}| {n_fmt}/{total_fmt} scanned{postfix}") as bar:
                for section, rule in layer.rules:
                    child = None
                    enabled = rule.get("enabled")
                    if enabled is False:
                        disabled += 1
                    else:
                        context = (f"{layer.package} / {layer.name}, rule "
                                   f"{rule.get('rule-number', '?')} ({rule.get('uid', '?')})")
                        if enabled is True:
                            warn = partial(diagnostic, prefix=f"{context}: ") if args.warnings else None
                            target = rule.get("inline-layer")
                            empty_inline = None
                            if target is not None:
                                child = layer.open_inline(target)
                                empty_inline = layer.empty_inline_names.get(reference_uid(target))
                            book.append(rule_row(layer, section, rule, warn, review=review, empty_inline=empty_inline))
                            layer_written += 1
                            written += 1
                        else:
                            invalid += 1
                            if args.warnings:
                                diagnostic(f"{context}: enabled: expected a JSON boolean, got {enabled!r}; skipped")
                    if args.progress:
                        bar.set_postfix(written=layer_written, refresh=False)
                        bar.update()
                    if child is not None:
                        yield child

        # Suspend the parent after writing its calling rule, then resume it
        # when the child's rules and any nested inner layers have been written.
        stack = [roots]
        try:
            while stack:
                layer = next(stack[-1], None)
                if layer is None:
                    stack.pop()
                else:
                    stack.append(write_layer(layer))
        finally:
            for iterator in reversed(stack):
                iterator.close()
    print(f"Wrote {written} enabled rules to {output} "
          f"({disabled} disabled, {invalid} with missing or invalid enabled state).")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="Show Package .tar.gz, extracted directory, or index.json")
    parser.add_argument("-o", "--output", type=Path, help="workbook path (default: access_rules.xls or .xlsm)")
    parser.add_argument("--xlsm", action="store_true", help="write a macro-enabled workbook without embedded macros")
    parser.add_argument("--progress", action="store_true", help="show a per-layer progress bar on STDERR")
    parser.add_argument("--warnings", action="store_true", help="show rule parsing warnings on STDERR (JSON diagnostics always appear)")
    args = parser.parse_args()
    suffix = ".xlsm" if args.xlsm else ".xls"
    output = args.output or Path("access_rules" + suffix)
    if output.suffix.lower() != suffix:
        parser.error(f"Output must end in {suffix} for the selected format")
    if output.resolve() == args.input.resolve():
        parser.error("The output path must differ from the input")
    try:
        export(args, output)
    except ModuleNotFoundError as exc:
        parser.exit(1, f"{parser.prog}: {exc}. Install scripts/requirements-excel.txt.\n")
    except (OSError, ValueError, RecursionError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
