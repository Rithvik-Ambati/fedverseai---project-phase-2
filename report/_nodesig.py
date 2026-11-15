p = "paper/parts/a_front.tex.in"
s = open(p, encoding="utf-8", newline="").read()
bs = chr(92)
old = bs + "IEEEauthorblockA{" + bs + "textit{Assistant Professor (Sl. Gd.)} " + bs + bs + "\n"
assert old in s, "not found"
s = s.replace(old, bs + "IEEEauthorblockA{", 1)
open(p, "w", encoding="utf-8", newline="").write(s)
i = s.index("Meena")
print(s[i - 60:i + 330])
