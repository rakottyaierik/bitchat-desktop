"""The alert sound, played by this program: browsers mute pages until they are clicked.

Built and played from memory. Only Windows can do this without extra packages, so
elsewhere the page plays the sound itself.
"""
from __future__ import annotations

import io
import logging
import math
import sys
import threading
import wave
from array import array

log = logging.getLogger("bitchat.sound")
AVAILABLE = sys.platform == "win32"
RATE = 44100
_playing = threading.Lock()


def ding_wav() -> bytes:
    samples = array("h")
    for i in range(int(RATE * 0.95)):
        t, level = i / RATE, 0.0
        for pitch, start in ((880.0, 0.0), (1318.5, 0.12)):
            if t >= start:
                age = t - start
                level += min(1, age / 0.005) * math.exp(-6 * age) * math.sin(2 * math.pi * pitch * age)
        samples.append(int(level * 0.4 * 32767))
    if sys.byteorder == "big":
        samples.byteswap()
    out = io.BytesIO()
    with wave.open(out, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(RATE)
        w.writeframes(samples.tobytes())
    return out.getvalue()


def ding() -> None:
    """Blocks until the sound ends, so call it in a thread."""
    if not AVAILABLE or not _playing.acquire(blocking=False):
        return
    try:
        import winsound
        winsound.PlaySound(ding_wav(), winsound.SND_MEMORY | winsound.SND_NODEFAULT)
    except RuntimeError as e:
        log.warning("could not play the alert sound: %s", e)
    finally:
        _playing.release()
