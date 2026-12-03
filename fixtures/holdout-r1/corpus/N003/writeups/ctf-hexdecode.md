# CTF writeup: "Hexed" (200 pts)

The challenge gave us a string: `666c61677b6578616d706c657d`.

Decoding it with `xxd -r -p` gives `flag{example}`. The intended trick was noticing the `66 6c 61 67` prefix, which is "flag" in ASCII. Solved in five minutes.
