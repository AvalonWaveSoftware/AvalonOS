"""Small terminal-screen decoder for ASCII Ratatui PTY assertions.

CSI cursor moves and erases are applied instead of searching the incremental
byte stream, where a visible word may be split by a cursor-position command.
"""


def screen_text(data, rows=30, columns=100):
    screen = [[' '] * columns for _ in range(rows)]
    x = y = 0
    i = 0
    while i < len(data):
        c = data[i]
        i += 1
        if c == 27 and i < len(data):
            if data[i] != ord('['):
                i += 1
                continue
            i += 1
            start = i
            while i < len(data) and not 0x40 <= data[i] <= 0x7e:
                i += 1
            if i == len(data):
                break
            params = data[start:i].decode('ascii', 'ignore').lstrip('?')
            final = chr(data[i])
            i += 1
            try:
                values = [int(p) if p else 0 for p in params.split(';')]
            except ValueError:
                continue
            first = values[0] if values else 0
            if final in 'Hf':
                y = max(0, (first or 1) - 1)
                x = max(0, ((values[1] if len(values) > 1 else 0) or 1) - 1)
            elif final == 'G':
                x = max(0, (first or 1) - 1)
            elif final == 'A':
                y = max(0, y - (first or 1))
            elif final == 'B':
                y = min(rows - 1, y + (first or 1))
            elif final == 'C':
                x = min(columns - 1, x + (first or 1))
            elif final == 'D':
                x = max(0, x - (first or 1))
            elif final == 'J' and first in (2, 3):
                screen = [[' '] * columns for _ in range(rows)]
            elif final == 'K' and 0 <= y < rows:
                if first == 0:
                    screen[y][x:] = [' '] * (columns - x)
                elif first == 1:
                    screen[y][:x + 1] = [' '] * (x + 1)
                elif first == 2:
                    screen[y] = [' '] * columns
            continue
        if c == 13:
            x = 0
        elif c == 10:
            y = min(rows - 1, y + 1)
        elif 32 <= c <= 126:
            if 0 <= y < rows and 0 <= x < columns:
                screen[y][x] = chr(c)
            x += 1
            if x >= columns:
                x = 0
                y = min(rows - 1, y + 1)
    return '\n'.join(''.join(line) for line in screen)
