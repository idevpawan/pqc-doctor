export function renderTable(headers: string[], rows: string[][]): string {
  const widths = headers.map((header, index) => {
    const cells = rows.map((row) => row[index] ?? '');
    return Math.max(header.length, ...cells.map((cell) => cell.length));
  });
  const paint = (cells: string[]) => cells.map((cell, index) => cell.padEnd(widths[index] ?? 0)).join('  ');
  const rule = widths.map((width) => '─'.repeat(width)).join('──');
  return [paint(headers), rule, ...rows.map((row) => paint(row))].join('\n');
}

export function markdownTable(headers: string[], rows: string[][]): string {
  const head = `| ${headers.map(escapeCell).join(' | ')} |`;
  const rule = `| ${headers.map((header) => (header === headers[0] ? '---' : '---:')).join(' | ')} |`;
  const body = rows.map((row) => `| ${row.map(escapeCell).join(' | ')} |`);
  return [head, rule, ...body].join('\n');
}

function escapeCell(value: string): string {
  return value.replace(/\|/g, '\\|').replace(/\n/g, ' ');
}
