from copy import copy
from io import StringIO
import os
import sys

import xlsxwriter
from xlsxwriter.worksheet import Worksheet

BASE_HEADERS = [
    'DOMAIN', 'USERNAME', 'LMHASH', 'NTHASH', 'PASSWORD', 'CRACKED', 'HAS_LM',
    'BLANK_PASSWORD', 'ENABLED', 'IS_ADMIN', 'KERBEROASTABLE', 'STUDENT',
    'LOCAL_PASS_REPEAT', 'PASS_REPEAT_COUNT', 'PASS_REPEAT_ACCOUNTS', 'SPRAY_USER', 'SPRAY_PASSWORD',
    'NOTABLE PASSWORD', 'EMAIL', 'JOB_TITLE', 'DESCRIPTION'
]

HIDE_COLUMNS = {'LMHASH', 'NTHASH'}
CONDITIONAL_HIDE_COLUMNS = {'ENABLED', 'IS_ADMIN', 'KERBEROASTABLE', 'STUDENT',
                            'LOCAL_PASS_REPEAT', 'SPRAY_USER', 'SPRAY_PASSWORD', 'NOTABLE PASSWORD', 'EMAIL'}
FIXED_WIDTH_COLUMNS = {'PASS_REPEAT_ACCOUNTS'}

# The parallel worksheet uses private XlsxWriter methods. Use it only on versions
# verified to produce the same worksheet and workbook parts.
PARALLEL_XLSX_VERSIONS = {"3.2.9", "3.3.5"}
ROW_BLOCK_SIZE = 512
MIN_PARALLEL_ROWS = 4096


def _supports_parallel_export():
    is_gil_enabled = getattr(sys, "_is_gil_enabled", None)
    return (
        sys.version_info >= (3, 14)
        and is_gil_enabled is not None
        and not is_gil_enabled()
        and xlsxwriter.__version__ in PARALLEL_XLSX_VERSIONS
    )


def default_thread_count():
    if _supports_parallel_export():
        return min(4, os.process_cpu_count() or 1)
    return 1


class _ParallelWorksheet(Worksheet):
    def _serialize_rows(self, start):
        sheet = copy(self)
        sheet.dim_rowmin = start
        sheet.dim_rowmax = min(start + ROW_BLOCK_SIZE - 1, self.dim_rowmax)
        sheet.fh = StringIO()
        Worksheet._write_rows(sheet)
        return sheet.fh.getvalue()

    def _write_rows(self):
        from concurrent.futures import ThreadPoolExecutor

        # Assign the only two formats in header/body order before sharing cells
        # with workers. Each worker writes its own buffer.
        self.report_header_format._get_xf_index()
        self.report_cell_format._get_xf_index()

        # XlsxWriter calculates row spans in groups of 16. Start each block at
        # a group boundary so its spans match those from the serial writer.
        starts = range(0, self.dim_rowmax + 1, ROW_BLOCK_SIZE)
        with ThreadPoolExecutor(max_workers=self.report_threads) as executor:
            for xml in executor.map(self._serialize_rows, starts, buffersize=2 * self.report_threads):
                self.fh.write(xml)


def create_formats(workbook):
    """Creates and returns cell formats for header and data cells."""
    cell_format = workbook.add_format({'align': 'top', 'font_size': 10})
    header_format = workbook.add_format({
        'align': 'top',
        'font_size': 11,
        'font_name': 'Barlow',
        'bg_color': '#D9D9D9'
    })
    return cell_format, header_format


def get_headers(user_database):
    headers = list(BASE_HEADERS)
    if any(getattr(user, "lacks_aes", False) for user in user_database):
        headers.append("LACKS_AES")
    return headers


def format_pass_repeat_accounts(user):
    return ", ".join(map(str, getattr(user, "pass_repeat_accounts", [])))


def prepare_data(user_database, headers):
    """Prepares data for writing, tracks column widths, and determines conditional column visibility."""
    column_widths = [len(header) for header in headers]
    data = []
    false_counts = {key: 0 for key in CONDITIONAL_HIDE_COLUMNS}
    total_rows = len(user_database)
    width_columns = [index for index, header in enumerate(headers)
                     if header not in FIXED_WIDTH_COLUMNS]
    visibility_columns = [(index, header) for index, header in enumerate(headers)
                          if header in CONDITIONAL_HIDE_COLUMNS]
    include_lacks_aes = "LACKS_AES" in headers

    for user in user_database:
        notable_str = ", ".join(map(str, user.notable_password)) if user.notable_password else ""
        values = [
            user.domain, user.username, user.lmhash, user.nthash,
            user.password if user.password else "",
            str(user.cracked), str(user.has_lm), str(user.blank_password),
            str(user.enabled), str(user.is_admin), str(user.kerberoastable),
            str(user.student), user.local_pass_repeat, user.pass_repeat,
            format_pass_repeat_accounts(user), user.spray_user, user.spray_password, notable_str, user.email,
            user.job_title if user.job_title else "",
            user.description if user.description else ""
        ]
        if include_lacks_aes:
            values.append(str(getattr(user, "lacks_aes", False)))
        data.append(values)

        for index in width_columns:
            value_width = len(str(values[index]))
            if value_width > column_widths[index]:
                column_widths[index] = value_width
        for index, header in visibility_columns:
            if values[index] == "False":
                false_counts[header] += 1

    return data, column_widths, false_counts, total_rows


def write_xlsx(file_date, user_database, threads=1):
    """Writes user data to an Excel file with formatting and hidden columns."""
    out_filename = f"passinspector_results_{file_date}.xlsx"
    print(f"Writing results in Excel format to {out_filename}")

    with xlsxwriter.Workbook(out_filename, {'strings_to_formulas': False}) as workbook:
        parallel = threads > 1 and len(user_database) >= MIN_PARALLEL_ROWS and _supports_parallel_export()
        if parallel:
            worksheet = workbook.add_worksheet(worksheet_class=_ParallelWorksheet)
        else:
            worksheet = workbook.add_worksheet()
        cell_format, header_format = create_formats(workbook)
        if parallel:
            worksheet.report_threads = min(threads, (len(user_database) // ROW_BLOCK_SIZE) + 1)
            worksheet.report_header_format = header_format
            worksheet.report_cell_format = cell_format

        worksheet.freeze_panes(1, 0)  # Freeze top row

        headers = get_headers(user_database)

        # Write headers
        for col, header in enumerate(headers):
            worksheet.write(0, col, header, header_format)

        # Prepare data
        data, column_widths, false_counts, total_rows = prepare_data(user_database, headers)

        # Write data
        for row, row_values in enumerate(data, start=1):
            for col, value in enumerate(row_values):
                worksheet.write(row, col, value, cell_format)

        # Adjust column widths
        for col, width in enumerate(column_widths):
            worksheet.set_column(col, col, width)

        # Hide specific columns
        for col, header in enumerate(headers):
            if header in HIDE_COLUMNS or (header in CONDITIONAL_HIDE_COLUMNS and false_counts[header] == total_rows):
                worksheet.set_column(col, col, None, None, {'hidden': True})

        worksheet.autofilter(0, 0, len(user_database), len(headers) - 1)  # Enable filtering
