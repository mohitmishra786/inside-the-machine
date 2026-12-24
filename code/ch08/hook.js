// Runs inside the program. The addresses come from trace.py.
// ANCHOR: hook
const program = Process.mainModule;

function hook(charge, discount) {
  Interceptor.attach(program.base.add(charge), {
    onEnter(args) {
      const show = args[0].readUtf8String();
      this.call = `${show}, ${args[1].toInt32()}, ${args[2].toInt32()}`;
    },
    onLeave(result) {
      const sum = result.toInt32();
      send(`charge(${this.call}) = ${sum}`);
      if (discount)
        result.replace(sum - discount);
    }
  });
}
// ANCHOR_END: hook

rpc.exports = { hook };
