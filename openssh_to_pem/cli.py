"""Command-line interface for openssh-to-pem."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .converter import (
    ConversionOptions,
    PemFormat,
    convert_bytes,
    convert_file,
    default_output_path,
    discover_openssh_keys,
    inspect_bytes,
)
from .errors import OpenSSHToPemError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="openssh-to-pem",
        description="将 OpenSSH 格式私钥（RSA / ECDSA / Ed25519 / DSA）转换为 PEM 格式（PKCS#8 或传统 PEM）。",
    )
    parser.add_argument(
        "inputs",
        nargs="+",
        help="输入私钥文件、目录，或使用 '-' 从标准输入读取",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="输出文件路径（仅单文件输入时有效；默认写入 <原文件名>.pem）",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=None,
        help="批量转换时的输出目录",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="将转换后的 PEM 输出到标准输出（仅单文件或 stdin 输入时有效）",
    )
    parser.add_argument(
        "-m",
        "--format",
        dest="pem_format",
        choices=[fmt.value for fmt in PemFormat],
        default=PemFormat.PKCS8.value,
        help="输出 PEM 子格式：pkcs8（默认，支持 RSA/ECDSA/Ed25519）或 traditional（RSA/ECDSA/DSA 传统头）",
    )
    parser.add_argument(
        "-r",
        "--recursive",
        action="store_true",
        help="输入包含目录时递归扫描子目录中的 OpenSSH 私钥",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="仅查看私钥格式、算法、加密状态与注释，不执行转换",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="配合 --inspect 以 JSON 格式输出元数据",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="直接覆盖原文件（原子替换并保持 0600 权限）",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="目标文件已存在时允许覆盖",
    )

    pass_group = parser.add_argument_group("密码选项")
    pass_group.add_argument(
        "--passphrase-env",
        metavar="VAR",
        help="从指定环境变量读取原私钥密码",
    )
    pass_group.add_argument(
        "--passphrase-file",
        type=Path,
        metavar="PATH",
        help="从指定文件读取原私钥密码（自动去除末尾换行）",
    )
    pass_group.add_argument(
        "--decrypt",
        "--no-passphrase",
        dest="decrypt",
        action="store_true",
        help="输出未加密的明文 PEM（默认会保留原私钥的加密状态）",
    )
    pass_group.add_argument(
        "--encrypt",
        action="store_true",
        help="交互式输入新密码以加密输出 PEM",
    )
    pass_group.add_argument(
        "--new-passphrase-env",
        metavar="VAR",
        help="从指定环境变量读取输出 PEM 的加密密码",
    )
    pass_group.add_argument(
        "--new-passphrase-file",
        type=Path,
        metavar="PATH",
        help="从指定文件读取输出 PEM 的加密密码（自动去除末尾换行）",
    )

    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="静默模式，仅在出错时输出信息",
    )
    parser.add_argument(
        "-V",
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _read_secret_from_env(var_name: str, label: str) -> str:
    value = os.environ.get(var_name)
    if value is None:
        raise OpenSSHToPemError(f"环境变量 {var_name} 未设置（用于读取{label}）。")
    return value


def _read_secret_from_file(path: Path, label: str) -> str:
    if not path.exists():
        raise OpenSSHToPemError(f"找不到{label}文件：{path}")
    return path.read_text(encoding="utf-8").rstrip("\r\n")


def _prompt_input_passphrase(source_label: str) -> str:
    if not sys.stdin.isatty():
        raise OpenSSHToPemError(
            f"私钥 {source_label} 已加密，但当前是非交互终端；请通过 --passphrase-env 或 --passphrase-file 提供密码。"
        )
    return getpass.getpass(f"请输入私钥密码 ({source_label}): ")


def _prompt_new_passphrase() -> str:
    if not sys.stdin.isatty():
        raise OpenSSHToPemError(
            "使用 --encrypt 需要交互式终端；非交互场景请使用 --new-passphrase-env 或 --new-passphrase-file。"
        )
    first = getpass.getpass("请输入输出 PEM 的新密码: ")
    second = getpass.getpass("请再次确认新密码: ")
    if first != second:
        raise OpenSSHToPemError("两次输入的新密码不一致。")
    if not first:
        raise OpenSSHToPemError("新密码不能为空；如需输出明文 PEM 请使用 --decrypt。")
    return first


def _validate_args(args: argparse.Namespace) -> None:
    if args.passphrase_env and args.passphrase_file:
        raise ValueError("--passphrase-env 与 --passphrase-file 不能同时使用。")
    new_pass_count = sum(
        (args.encrypt, args.new_passphrase_env is not None, args.new_passphrase_file is not None)
    )
    if new_pass_count > 1:
        raise ValueError("--encrypt、--new-passphrase-env、--new-passphrase-file 只能三选一。")
    if args.decrypt and new_pass_count > 0:
        raise ValueError("--decrypt 不能与输出加密选项同时使用。")
    if args.output and args.out_dir:
        raise ValueError("--output 与 --out-dir 不能同时使用。")
    if args.stdout and (args.output or args.out_dir or args.in_place):
        raise ValueError("--stdout 不能与 --output、--out-dir 或 --in-place 同时使用。")
    if args.in_place and (args.output or args.out_dir):
        raise ValueError("--in-place 不能与 --output 或 --out-dir 同时使用。")


def _expand_inputs(raw_inputs: list[str], *, recursive: bool) -> tuple[bool, list[Path]]:
    if raw_inputs == ["-"]:
        return True, []
    if "-" in raw_inputs:
        raise ValueError("标准输入 '-' 不能与其他文件或目录参数混用。")

    files: list[Path] = []
    for item in raw_inputs:
        path = Path(item)
        if not path.exists():
            raise FileNotFoundError(f"路径不存在：{path}")
        if path.is_dir():
            discovered = discover_openssh_keys(path, recursive=recursive)
            files.extend(discovered)
        else:
            files.append(path)
    return False, files


def _run_inspect(use_stdin: bool, files: list[Path], *, as_json: bool) -> int:
    records: list[dict] = []
    exit_code = 0

    targets: list[tuple[str, bytes]] = []
    if use_stdin:
        targets.append(("<stdin>", sys.stdin.buffer.read()))
    else:
        for path in files:
            targets.append((str(path), path.read_bytes()))

    for label, data in targets:
        try:
            info = inspect_bytes(data)
            records.append(
                {
                    "path": label,
                    "key_type": info.key_type,
                    "algorithm": info.algorithm,
                    "encrypted": info.encrypted,
                    "cipher": info.cipher,
                    "kdf": info.kdf,
                    "comment": info.comment,
                    "supported_formats": list(info.supported_formats),
                }
            )
        except OpenSSHToPemError as exc:
            exit_code = 1
            if as_json:
                records.append({"path": label, "error": str(exc)})
            else:
                print(f"[ERROR] {label}: {exc}", file=sys.stderr)

    if as_json:
        print(json.dumps(records, ensure_ascii=False, indent=2))
    else:
        for rec in records:
            enc_desc = f"是 ({rec['cipher']}/{rec['kdf']})" if rec["encrypted"] else "否"
            fmts = ", ".join(rec["supported_formats"]) or "无"
            comment_part = f" | 注释: {rec['comment']}" if rec.get("comment") else ""
            print(
                f"{rec['path']}: 算法={rec['algorithm']} ({rec['key_type']}) | "
                f"加密={enc_desc} | 支持输出={fmts}{comment_part}"
            )
    return exit_code


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        _validate_args(args)
        use_stdin, files = _expand_inputs(args.inputs, recursive=args.recursive)
    except ValueError as exc:
        print(f"参数错误：{exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1

    if args.inspect:
        if not use_stdin and not files:
            print("未在指定目录中发现 OpenSSH 私钥文件。", file=sys.stderr)
            return 1
        return _run_inspect(use_stdin, files, as_json=args.json)

    if not use_stdin and not files:
        print("未在指定目录中发现 OpenSSH 私钥文件。", file=sys.stderr)
        return 1

    if args.output and (use_stdin is False and len(files) != 1):
        print("参数错误：多文件输入时请使用 --out-dir 而非 --output。", file=sys.stderr)
        return 2
    if args.stdout and not use_stdin and len(files) != 1:
        print("参数错误：--stdout 仅支持单个输入文件或标准输入 '-'。", file=sys.stderr)
        return 2
    if use_stdin and args.in_place:
        print("参数错误：标准输入 '-' 不支持 --in-place。", file=sys.stderr)
        return 2
    if use_stdin and not args.stdout and args.output is None:
        args.stdout = True

    try:
        input_pass: str | None = None
        if args.passphrase_env:
            input_pass = _read_secret_from_env(args.passphrase_env, "原私钥密码")
        elif args.passphrase_file:
            input_pass = _read_secret_from_file(args.passphrase_file, "原私钥密码")

        output_pass: str | None = None
        if args.new_passphrase_env is not None:
            output_pass = _read_secret_from_env(args.new_passphrase_env, "新密码")
        elif args.new_passphrase_file:
            output_pass = _read_secret_from_file(args.new_passphrase_file, "新密码")
        elif args.encrypt:
            output_pass = _prompt_new_passphrase()

        options = ConversionOptions(
            output_format=PemFormat(args.pem_format),
            input_passphrase=input_pass,
            output_passphrase=output_pass,
            decrypt=args.decrypt,
            passphrase_provider=None if use_stdin else _prompt_input_passphrase,
        )

        if use_stdin:
            raw = sys.stdin.buffer.read()
            result = convert_bytes(raw, options, source_label="<stdin>")
            if args.stdout:
                sys.stdout.buffer.write(result.pem_bytes)
                sys.stdout.buffer.flush()
            else:
                from .converter import write_pem_atomic

                assert args.output is not None
                write_pem_atomic(args.output, result.pem_bytes, force=args.force)
                if not args.quiet:
                    _print_success("<stdin>", args.output, result)
            return 0

        if args.stdout:
            src = files[0]
            result = convert_bytes(src.read_bytes(), options, source_label=str(src))
            sys.stdout.buffer.write(result.pem_bytes)
            sys.stdout.buffer.flush()
            return 0

        outputs = []
        inputs = {src.resolve() for src in files}
        destinations = set()
        for src in files:
            path = src if args.in_place else args.output or default_output_path(src, args.out_dir)
            target = path.resolve()
            if target in destinations or (not args.in_place and target in inputs):
                raise OpenSSHToPemError(f"输出路径与其他输出或输入文件冲突：{path}")
            destinations.add(target)
            outputs.append(path)

        failures = 0
        for src, out_path in zip(files, outputs):
            try:
                dst, result = convert_file(
                    src,
                    out_path,
                    options,
                    force=args.force,
                    in_place=args.in_place,
                )
                if not args.quiet:
                    _print_success(str(src), dst, result)
            except (OpenSSHToPemError, FileExistsError, OSError) as exc:
                failures += 1
                print(f"[FAILED] {src}: {exc}", file=sys.stderr)

        return 1 if failures else 0
    except KeyboardInterrupt:
        print("\n已取消。", file=sys.stderr)
        return 130
    except (OpenSSHToPemError, OSError) as exc:
        print(f"错误：{exc}", file=sys.stderr)
        return 1


def _print_success(src: str, dst: Path, result) -> None:
    enc_tag = "已加密" if result.output_encrypted else "未加密"
    print(
        f"[OK] {src} -> {dst} ({result.algorithm}, {result.output_format.value}, {enc_tag})",
        file=sys.stderr,
    )


if __name__ == "__main__":
    raise SystemExit(main())
