import json, struct, sys, time
sys.path.insert(0, '/tmp/v19/work'); sys.path.insert(0, '/tmp/v19/merge')
import fdlib as L
st = json.load(open('/tmp/v19/work/elfldrrun-state.json'))
print('calling entry %#x with payload_args %#x' % (st['entry'], st['R']), flush=True)
t0 = time.time()
js = 'var rr = await stage_second_pass([{address: %#x, args: [%#x]}], {main:true, attach:true}); return zkOHexN(rr[0]);' % (st['entry'], st['R'])
v = L.js(js, 'call elfldr entry %#x' % st['entry'], 120.0)
print('entry returned after %.1fs: %s' % (time.time() - t0, v), flush=True)
try:
    out = L.pieces(st['R'] + 0x140, 4)
    print('payloadout raw=%s signed=%d' % (out.hex(), struct.unpack('<i', out)[0]), flush=True)
except Exception as e:
    print('payloadout read failed:', e, flush=True)
