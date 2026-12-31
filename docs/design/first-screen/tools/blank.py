# -*- coding: utf-8 -*-
"""화면에서 가장 큰 빈 사각형이 차지하는 비율. 사용: python blank.py <PNG...>  (pillow 필요)

8px 칸으로 나눠 칸 안의 색이 거의 하나면 빈칸으로 본다. 빈 카드를 늘려도 빈칸으로 센다.
"""
import sys
from PIL import Image

for f in sys.argv[1:]:
    im = Image.open(f).convert("L")
    c = 8 * max(1, round(im.width / 1440)) if im.width >= 2560 else 8
    w, h = im.width // c, im.height // c
    px = im.load()
    best, hist = 0, [0] * w
    for y in range(h):
        for x in range(w):
            v = [px[x * c + i, y * c + j] for i in range(0, c, 2) for j in range(0, c, 2)]
            hist[x] = hist[x] + 1 if max(v) - min(v) <= 3 else 0
        st = []
        for x in range(w + 1):
            cur = hist[x] if x < w else 0
            i = x
            while st and st[-1][1] >= cur:
                i, hh = st.pop()
                best = max(best, hh * (x - i))
            st.append((i, cur))
    print(f"{f.split('/')[-1]}\t{best / (w * h):.0%}")
