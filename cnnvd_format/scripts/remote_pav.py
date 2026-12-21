#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import argparse
import logging
import tempfile

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(levelname)s: %(message)s'
)
logger = logging.getLogger(__name__)


def remove_pav_with_count(
    input_file: str,
    output_file: str,
    chunk_size: int = 1024 * 1024,
) -> tuple[bool, int]:
    """
    流式删除 XML 中所有 <PAV>...</PAV> 节点，并返回删除数量。

    先写入输出目录下的临时文件，成功后再原子替换目标文件；失败时不会
    留下半截输出，也不会覆盖或截断已有文件。输入与输出为同一文件时拒绝执行。

    返回:
        (ok, removed_count)
    """
    start_tag = b"<PAV>"
    end_tag = b"</PAV>"
    max_buffer_size = 10 * 1024 * 1024  # 10MB 上限，防止内存爆炸

    input_real = os.path.realpath(os.path.abspath(input_file))
    output_real = os.path.realpath(os.path.abspath(output_file))
    if input_real == output_real:
        logger.error("输入和输出文件不能相同: %s", input_file)
        return False, 0

    removing = False
    buffer = b""
    removed = 0
    temp_path = None

    try:
        with open(input_file, "rb") as fin:
            out_dir = os.path.dirname(output_real) or "."
            fd, temp_path = tempfile.mkstemp(
                prefix=".pav-", suffix=".tmp", dir=out_dir
            )
            with os.fdopen(fd, "wb") as fout:
                while True:
                    chunk = fin.read(chunk_size)

                    if not chunk:
                        break

                    buffer += chunk

                    if len(buffer) > max_buffer_size:
                        logger.warning(
                            "Buffer 超过 %sMB，可能存在未闭合标签",
                            max_buffer_size / 1024 / 1024,
                        )
                        return False, 0

                    while True:
                        if removing:
                            end_index = buffer.find(end_tag)

                            if end_index == -1:
                                # 保留最后几个字节，防止结束标签跨 chunk
                                buffer = buffer[-len(end_tag):]
                                break

                            buffer = buffer[end_index + len(end_tag):]
                            removing = False
                            removed += 1
                        else:
                            start_index = buffer.find(start_tag)

                            if start_index == -1:
                                # 写入安全部分，保留末尾防止开始标签跨 chunk
                                keep = len(buffer) - len(start_tag)

                                if keep > 0:
                                    fout.write(buffer[:keep])
                                    buffer = buffer[keep:]

                                break

                            fout.write(buffer[:start_index])
                            buffer = buffer[start_index + len(start_tag):]
                            removing = True

                if removing:
                    logger.error("发现未闭合的 <PAV> 标签: %s", input_file)
                    return False, 0

                if buffer:
                    fout.write(buffer)

                fout.flush()
                os.fsync(fout.fileno())

        os.replace(temp_path, output_file)
        temp_path = None
        return True, removed

    except FileNotFoundError:
        logger.error("文件不存在: %s", input_file)
        return False, 0
    except PermissionError:
        logger.error("无权限访问文件: %s", input_file)
        return False, 0
    except OSError as e:
        logger.error("文件操作失败: %s", e)
        return False, 0
    finally:
        if temp_path:
            try:
                os.unlink(temp_path)
            except OSError:
                pass


def remove_pav(input_file: str, output_file: str, chunk_size: int = 1024 * 1024) -> bool:
    """流式删除 XML 中所有 <PAV>...</PAV> 节点。成功返回 True。"""
    ok, _ = remove_pav_with_count(input_file, output_file, chunk_size=chunk_size)
    return ok


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="流式删除 XML 中所有 <PAV>...</PAV> 节点"
    )
    parser.add_argument(
        "-f", "--file",
        required=True,
        help="输入 XML 文件路径"
    )
    parser.add_argument(
        "-o", "--output",
        help="输出文件路径（默认: <输入文件名>_no_pav.xml）"
    )
    args = parser.parse_args()

    src = args.file
    dst = args.output

    # 自动生成输出文件名
    if not dst:
        base, ext = os.path.splitext(src)
        dst = f"{base}_no_pav{ext}"

    logger.info(f"输入: {src}")
    logger.info(f"输出: {dst}")

    success, removed = remove_pav_with_count(src, dst)

    if success:
        output_size = os.path.getsize(dst) / 1024 / 1024
        logger.info(f"完成，删除 {removed} 个 <PAV> 节点，输出文件大小: {output_size:.2f} MB")
    else:
        logger.error("处理失败，请检查输入文件")
