import assert from 'node:assert/strict'

// RPC v9 将完整握手、调用上下文和业务数据放在帧头之后。
export function encodeFrame({ context, handshake, params, result, error, ...header }, payload = Buffer.alloc(0)) {
  const encode = value => value === undefined ? Buffer.alloc(0) : Buffer.from(JSON.stringify(value))
  const contextBytes = encode(context)
  const data = encode({ hello: handshake, call: params, result, error }[header.type])
  if (contextBytes.length) header.context_bytes = contextBytes.length
  if (data.length) header.data_bytes = data.length
  const control = encode(header), prefix = Buffer.alloc(12)
  prefix.writeUInt32BE(control.length)
  prefix.writeBigUInt64BE(BigInt(contextBytes.length + data.length + payload.length), 4)
  return Buffer.concat([prefix, control, contextBytes, data, payload])
}

// 模拟 RPC v9 宿主的执行授权与回调回收，首次恢复延迟以验证等待期间不会继续执行。
export function createScheduler(send) {
  const calls = new Map(), callbacks = new Map()
  let delayed = false, suspensions = 0, resumptions = 0, consumed = 0
  return {
    handle(frame) {
      if (frame.type === 'callback') {
        assert.ok(!calls.has(frame.parent_id) || calls.get(frame.parent_id).phase === 'running')
        callbacks.set(frame.id, frame.parent_id)
      } else if (frame.type === 'suspend') {
        const previous = calls.get(frame.id)
        assert.equal(previous?.phase ?? 'running', 'running')
        assert.equal(frame.epoch, (previous?.epoch ?? 0) + 1)
        calls.set(frame.id, { epoch: frame.epoch, phase: 'suspended' })
        suspensions++
        return true
      } else if (frame.type === 'resume') {
        const call = calls.get(frame.id)
        assert.equal(call?.phase, 'suspended')
        assert.equal(call.epoch, frame.epoch)
        call.phase = 'resuming'
        const grant = () => {
          call.phase = 'running'
          resumptions++
          send({ type: 'resumed', id: frame.id, epoch: frame.epoch })
        }
        if (!delayed) { delayed = true; setTimeout(grant, 30) }
        else grant()
        return true
      } else if (frame.type === 'callback_consumed') {
        assert.equal(callbacks.get(frame.id), frame.parent_id)
        callbacks.delete(frame.id)
        consumed++
        return true
      } else if (frame.type === 'result' || frame.type === 'error') {
        assert.ok(!calls.has(frame.id) || calls.get(frame.id).phase === 'running', 'Parent continued before execution grant')
        calls.delete(frame.id)
      }
      return false
    },
    verify(requireProgress = true) {
      if (requireProgress) assert.ok(suspensions > 0 && resumptions > 0 && consumed > 0)
      assert.equal(suspensions, resumptions)
      assert.equal(calls.size, 0)
      assert.equal(callbacks.size, 0)
      return { suspensions, resumptions, consumed }
    },
  }
}
