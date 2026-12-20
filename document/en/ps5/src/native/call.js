//#region State
const SIZE_ADJUST = ['110%', '111%'];

let adjust_toggle = 0;

function next_size_adjust() {
  adjust_toggle ^= 1;
  return SIZE_ADJUST[adjust_toggle];
}
//#endregion

function arm_stage() {
  const { module, targets, callable } = native_context;
  arw_handoff.properties_context.setLineDash(FAKE_PROPERTIES);
  configure_map_face(arw_handoff.packed_properties);
  target.family = arw_handoff.family_name;
  pack_callback_graph(arw_handoff.backing, arw_handoff.packed_properties, module, callable);
  stage_write64(stage_view, STAGE_K, targets.ap);
}

function trigger_stage() {
  target.sizeAdjust = next_size_adjust();
}

//#region Native sequence
let native_returned = false; // one NATIVE_OK line per page: the first post-verdict chain that came back

function native_sequence(calls, return_offset = RESULT_OFF, forced_slot = 0) {
  if (!native_context) throw new Error('native context is not ready');
  if (!arw_handoff) throw new Error('ARW handoff is not ready');
  if (!stage_view) throw new Error('stage is not ready');
  if (!Array.isArray(calls) || calls.length === 0) throw new TypeError('calls must be a non-empty array');
  for (const call of calls) {
    if (!call || !Number.isSafeInteger(call.address) || !Array.isArray(call.args) || call.args.length > 6) throw new TypeError('invalid call');
  }

  const offset = to_number(return_offset);
  if (offset % 8 !== 0 || offset < RESULT_OFF || offset + 8 * calls.length > HEAP_OFFSET) throw new RangeError('invalid return offset');

  const { module, stage, targets } = native_context;
  const snapshot = snapshot_carrier();

  const arm = arm_stage;
  const trigger = trigger_stage;

  // Research fork 2026-12-07 (batch #6). The slot the chain returns to is
  // captured the way boot.js captures it for the main sequence: two captures,
  // then the pivot, all three triggered from THIS frame, one statement below
  // the other. The slot moves with the JS stack depth — the first draft
  // captured inside a nested closure, pivoted here, measured a slot 0x310
  // below the main chain's in 24 of 24 runs, and stopped there. The slot's
  // content is not read and not rewritten: nothing in the chain touches the
  // real stack, and read_memory is not the tool to look at it with.
  const read_slot = (mark) => {
    const lo = stage_view.getUint32(mark, true);
    const hi = stage_view.getUint32(mark + 4, true);
    if (lo === 0xffffffff && hi === 0xffffffff) throw new Error('STACK_CAPTURE_NOT_EXECUTED');
    if (!hi || hi >= 0x80000000 || lo & 7) throw new Error('STACK_CAPTURE_INVALID');
    const rsp = hi * 4294967296 + lo;
    if (rsp >= stage.backing && rsp < stage.backing + STAGE_SIZE) throw new Error('STACK_CAPTURE_INVALID');
    return rsp;
  };
  const result_at = (index) => {
    if (result_is_seeded(offset + index * 8)) throw new Error('NATIVE_CHAIN_NOT_EXECUTED');
    return (BigInt(stage_view.getUint32(offset + index * 8 + 4, true)) << 32n) | BigInt(stage_view.getUint32(offset + index * 8, true));
  };

  for (let index = 0; index < calls.length; index++) seed_result(offset + index * 8);

  try {
    let return_slot = forced_slot;
    if (!return_slot) {
      let c0 = 0;
      let c1 = 0;
      for (let pass = 0; pass < 2; ++pass) {
        const mark = STAGE_MARK + pass * STAGE_MARK_STRIDE;
        stage_write64(stage_view, mark, 0xffffffffffffffffn);
        disarm_stage();
        arm();
        stage_write64(stage_view, STAGE_K + 8, stage.backing + mark);
        stage_write64(stage_view, STAGE_K + 16, targets.capture_target);
        trigger();
        if (pass === 0) c0 = read_slot(mark);
        else c1 = read_slot(mark);
        restore_carrier(snapshot);
        if (!carrier_matches(snapshot)) throw new Error('CAPTURE_CARRIER_RESTORE');
      }
      if (c0 !== c1) throw new Error('STACK_UNSTABLE_' + (c1 - c0));
      // same thread stack as the main sequence's slot, or the capture is junk
      const main = native_context.stack_slot;
      if (!(Number.isSafeInteger(main) && main > 0 && Math.abs(c1 - main) <= 0x4000)) throw new Error('STACK_SANITY_' + (c1 - main));
      return_slot = c1;
      beacon('NATIVE', `addr=0x${hex64(calls[0].address)}|args=${calls[0].args.length}|calls=${calls.length}|rsp=0x${hex64(c1)}|d=${c1 - main}`);
      flush_beacons();
    }

    arm();
    build_call_sequence(stage, targets, calls, return_slot, offset);
    trigger();
    if (!native_returned) {
      // sent at once: its presence means a post-verdict chain came back cleanly
      native_returned = true;
      beacon('NATIVE_OK', `calls=${calls.length}|r=0x${result_at(0).toString(16).padStart(16, '0')}`); // a BigInt: hex64() is for Numbers
      flush_beacons();
    }
  } finally {
    disarm_stage();
    restore_carrier(snapshot);
    try {
      arw_handoff.properties_context.setLineDash(DASH);
    } catch (ignore_dash) {}
  }

  if (!carrier_matches(snapshot)) throw new Error('NATIVE_CARRIER_RESTORE');
  const results = [];
  for (let index = 0; index < calls.length; index++) results.push(result_at(index));
  return results;
}

function native_call(address, args, return_offset = RESULT_OFF, rax = null, forced_slot = 0) {
  if (!Array.isArray(args)) throw new TypeError('args must be an array');
  if (args.length > 6) throw new RangeError('more than 6 arguments is not supported');
  return native_sequence([{ address: address, args: args, rax: rax }], return_offset, forced_slot)[0];
}

//#endregion

//#region Second pass (research fork v13)
// The main pass of boot.js returns cleanly on every page. The helper above
// (native_sequence) never did: batches #7 and #12, NATIVE then nothing — the
// page died at its pivot, before a single chain instruction (no connection
// was ever opened). It differs from the main pass in three ways: the main
// pass runs with the stage face still in the font set (the teardown removes
// it before the verdict), sets the face up ONCE before its passes instead of
// before every pass, and arms with pack_callback_graph + STAGE_K alone.
// This is the main pass's loop again, after the verdict, for one chain:
//   options.main    (default) boot.js's shape; false = the old helper's arming
//   options.attach  (default) the stage face back in the set for the passes
// All three triggers come from ONE statement; the loop runs after an await.
// v14: the end check leaves alone the default slot of a call that stores its
// result elsewhere (v13 required every slot and so reported a chain that ran).
async function stage_second_pass(calls, options) {
  if (!native_context) throw new Error('native context is not ready');
  if (!arw_handoff) throw new Error('ARW handoff is not ready');
  if (!stage_view) throw new Error('stage is not ready');
  if (!Array.isArray(calls) || calls.length === 0 || calls.length > 40) throw new TypeError('calls must be an array of one to forty calls');
  for (const call of calls) {
    if (!call || !Number.isSafeInteger(call.address) || !Array.isArray(call.args) || call.args.length > 6) throw new TypeError('invalid call');
  }
  const main = !options || options.main !== false;
  const attach = !options || options.attach !== false;
  const { module, stage, targets } = native_context;
  await null; // as the main pass, which runs in a continuation
  let snapshot = null;
  let added = false;
  try {
    if (main) {
      // what boot.js does once before its passes, and its teardown undid
      if (attach && stage_set && stage_face && stage_set.has(stage_face) !== true) {
        stage_set.add(stage_face);
        added = stage_set.has(stage_face) === true;
        if (!added) throw new Error('SECOND_STAGE_SET_ADD');
        beacon('PV2_SET', 'added=1'); // sent at once: a page that dies here is told from one that dies at a trigger
        flush_beacons();
      }
      arw_handoff.properties_context.setLineDash(FAKE_PROPERTIES);
      configure_map_face(arw_handoff.packed_properties);
      target.family = arw_handoff.family_name;
      if (String(target.family) !== arw_handoff.family_name) throw new Error('SECOND_TARGET_FAMILY');
    }
    snapshot = snapshot_carrier();
    let c0 = 0;
    let c1 = 0;
    for (let pass = 0; pass < 3; ++pass) {
      if (main) {
        pack_callback_graph(arw_handoff.backing, arw_handoff.packed_properties, module, stage.backing + STAGE_K);
        stage_write64(stage_view, STAGE_K, targets.ap);
      } else {
        arm_stage();
      }
      if (pass < 2) {
        const mark = STAGE_MARK + pass * STAGE_MARK_STRIDE;
        stage_write64(stage_view, mark, 0xffffffffffffffffn);
        stage_write64(stage_view, STAGE_K + 8, stage.backing + mark);
        stage_write64(stage_view, STAGE_K + 16, targets.capture_target);
      } else {
        const l0 = stage_view.getUint32(STAGE_MARK, true);
        const h0 = stage_view.getUint32(STAGE_MARK + 4, true);
        const l1 = stage_view.getUint32(STAGE_MARK + STAGE_MARK_STRIDE, true);
        const h1 = stage_view.getUint32(STAGE_MARK + STAGE_MARK_STRIDE + 4, true);
        c0 = l0 + h0 * 4294967296;
        c1 = l1 + h1 * 4294967296;
        if (!h0 || h0 >= 0x80000000 || l0 & 7 || !h1 || h1 >= 0x80000000 || l1 & 7 || c0 !== c1) throw new Error('STACK_UNSTABLE_' + (c1 - c0));
        if (c1 >= stage.backing && c1 < stage.backing + STAGE_SIZE) throw new Error('STACK_CAPTURE_INVALID');
        for (let index = 0; index < calls.length; index++) seed_result(RESULT_OFF + index * 8);
        build_call_sequence(stage, targets, calls, c1, RESULT_OFF);
      }
      beacon('PV2_PRE', 'pass=' + pass + (pass < 2 ? '' : '|slot=0x' + hex64(c1) + '|d=' + (c1 - native_context.stack_slot) + '|calls=' + calls.length + '|main=' + (main ? 1 : 0) + '|attach=' + (attach && added ? 1 : 0)));
      target.sizeAdjust = next_size_adjust();
      beacon('PV2_RET', 'pass=' + pass);
      flush_beacons();
      restore_carrier(snapshot);
      if (!carrier_matches(snapshot)) throw new Error('PASS_' + pass + '_CARRIER_RESTORE');
    }
  } finally {
    disarm_stage(); // nothing else may fall into a chain of ours
    if (snapshot) restore_carrier(snapshot);
    if (added) {
      try {
        stage_set.delete(stage_face);
      } catch (ignore_face) {}
    }
    try {
      arw_handoff.properties_context.setLineDash(DASH);
    } catch (ignore_dash) {}
  }
  if (!carrier_matches(snapshot)) throw new Error('NATIVE_CARRIER_RESTORE');
  const results = [];
  for (let index = 0; index < calls.length; index++) {
    // A call that stores its result somewhere else never writes its default
    // slot: nothing can be required of that slot (batch #13 raised a false
    // NATIVE_CHAIN_NOT_EXECUTED on eight such calls). A call with no result
    // address of its own must have written its slot, or the chain did not run.
    if (calls[index].result === undefined && result_is_seeded(RESULT_OFF + index * 8)) throw new Error('NATIVE_CHAIN_NOT_EXECUTED');
    results.push((BigInt(stage_view.getUint32(RESULT_OFF + index * 8 + 4, true)) << 32n) | BigInt(stage_view.getUint32(RESULT_OFF + index * 8, true)));
  }
  return results;
}
//#endregion
