/* C2 mic capture: hands raw 128-sample float blocks to the page. No network, no storage. */
registerProcessor("pcm-capture", class extends AudioWorkletProcessor {
  process(inputs) {
    var ch = inputs[0] && inputs[0][0];
    if (ch && ch.length) { this.port.postMessage(ch.slice(0)); }
    return true;
  }
});
