# Draws SecHUD.ico: the red name plate with one cut corner, and the angular shield from the app's top bar.
# Only needed when the icon changes. Run:  python tools/make_icon.py SecHUD.ico preview.png
# It uses Python with the Pillow package to draw. The app itself still has no third-party parts.
import io, struct, sys
from PIL import Image, ImageDraw

RED = (255, 0, 60, 255)      # #FF003C, the plate
INK = (10, 8, 14, 255)       # #0A080E, the shield
SHIELD = [(4, 3), (16, 3), (20, 7), (20, 15), (12, 21), (4, 15)]   # the Path in MainWindow.xaml, on a 24 grid
BAR = (8, 16, 12)            # from x, to x, at y

def inset(points, d):
    """The same convex shape, moved inward by d on every side."""
    n = len(points); lines = []
    area = sum(points[i][0] * points[(i + 1) % n][1] - points[(i + 1) % n][0] * points[i][1] for i in range(n))
    sign = 1 if area > 0 else -1
    for i in range(n):
        (x1, y1), (x2, y2) = points[i], points[(i + 1) % n]
        dx, dy = x2 - x1, y2 - y1; length = (dx * dx + dy * dy) ** 0.5
        nx, ny = -dy / length * sign, dx / length * sign          # pointing inward
        lines.append(((x1 + nx * d, y1 + ny * d), (dx, dy)))
    out = []
    for i in range(n):
        (p, r), (q, s) = lines[i - 1], lines[i]
        cross = r[0] * s[1] - r[1] * s[0]
        t = ((q[0] - p[0]) * s[1] - (q[1] - p[1]) * s[0]) / cross
        out.append((p[0] + r[0] * t, p[1] + r[1] * t))
    return out

def draw(size):
    big = size * 8 if size < 128 else size * 4
    image = Image.new('RGBA', (big, big), (0, 0, 0, 0))
    pen = ImageDraw.Draw(image)
    cut = 0.26 * big
    pen.polygon([(0, 0), (big - cut, 0), (big, cut), (big, big), (0, big)], fill=RED)
    # Small sizes get a bigger shield with a heavier line, so it still reads at 16 pixels.
    scale = (0.80 if size <= 24 else 0.72) * big / 24.0
    stroke = (3.0 if size <= 24 else 2.4)
    ox = (big - 24 * scale) / 2.0 + 0.0 * scale
    oy = (big - 24 * scale) / 2.0 + 0.5 * scale
    place = lambda pts: [(ox + x * scale, oy + y * scale) for x, y in pts]
    pen.polygon(place(inset(SHIELD, -stroke / 2)), fill=INK)
    pen.polygon(place(inset(SHIELD, stroke / 2)), fill=RED)
    x1, x2, y = BAR
    pen.rectangle([ox + x1 * scale, oy + (y - stroke / 2) * scale, ox + x2 * scale, oy + (y + stroke / 2) * scale], fill=INK)
    return image.resize((size, size), Image.LANCZOS)

def write_ico(path, sizes):
    blobs = []
    for size in sizes:
        buffer = io.BytesIO(); draw(size).save(buffer, format='PNG', optimize=True); blobs.append(buffer.getvalue())
    with open(path, 'wb') as out:
        out.write(struct.pack('<HHH', 0, 1, len(sizes)))
        offset = 6 + 16 * len(sizes)
        for size, blob in zip(sizes, blobs):
            out.write(struct.pack('<BBBBHHII', size % 256, size % 256, 0, 0, 1, 32, len(blob), offset)); offset += len(blob)
        for blob in blobs: out.write(blob)

if __name__ == '__main__':
    write_ico(sys.argv[1], [16, 24, 32, 48, 64, 256])
    sheet = Image.new('RGBA', (16 + 24 + 32 + 48 + 64 + 256 + 70, 276), (30, 30, 34, 255)); x = 10
    for size in [16, 24, 32, 48, 64, 256]:
        sheet.paste(draw(size), (x, 266 - size), draw(size)); x += size + 10
    sheet.save(sys.argv[2])
