"""Log every call of toll with Frida.

Usage: python3 code/ch13/hook.py TOLL PROGRAM [CHECK]
"""
import sys
import threading

import frida

# ANCHOR: hook
HOOK = """
rpc.exports.hook = function (offset) {
  const toll = Process.mainModule.base.add(offset);
  Interceptor.attach(toll, {
    onEnter(args) { this.wheels = args[0].toInt32(); },
    onLeave(sum) {
      send(`toll(${this.wheels}, ...) = ${sum.toInt32()}`);
    }
  });
  Interceptor.flush();
  if (Process.arch === "x64")
    send(`toll now begins with ${toll.readU8().toString(16)}`);
};
"""
# ANCHOR_END: hook


def main():
    ended, lines = threading.Event(), []
    pid = frida.spawn(sys.argv[2:], stdio="inherit")
    session = frida.attach(pid)
    session.on("detached", lambda *_: ended.set())
    script = session.create_script(HOOK)
    script.on("message", lambda m, _: lines.append(m.get("payload", m)))
    script.load()
    script.exports_sync.hook(int(sys.argv[1], 16))
    frida.resume(pid)
    ended.wait(60)
    print(*lines, sep="\n")


if __name__ == "__main__":
    main()
