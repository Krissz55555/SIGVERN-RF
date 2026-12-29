"""Diagnostic builds only: compile a local HWCDC copy with strict try-write.

The installed framework is never edited. Fail closed if the audited source
anchors change. The ordinary timeout>0 driver behavior remains untouched.
"""
from pathlib import Path
import hashlib


def patched(source):
    signature = 'size_t HWCDC::write(const uint8_t *buffer, size_t size)\n{'
    guarded = '''extern "C" bool sigvernExportDiagWriteAllowed();
size_t HWCDC::write(const uint8_t *buffer, size_t size)
{
    if(!sigvernExportDiagWriteAllowed()) return 0;'''
    lock_anchor = '''    if(xSemaphoreTake(tx_lock, tx_timeout_ms / portTICK_PERIOD_MS) != pdPASS){
        return 0;
    }
    if(!isCDC_Connected()) {'''
    lock_guard = '''    if(xSemaphoreTake(tx_lock, tx_timeout_ms / portTICK_PERIOD_MS) != pdPASS){
        return 0;
    }
    if(!sigvernExportDiagWriteAllowed()) {
        xSemaphoreGive(tx_lock);
        return 0;
    }
    if(!isCDC_Connected()) {'''
    old = '''    if(!isCDC_Connected()) {
        // just pop/push RingBuffer and apply FIFO policy
        flushTXBuffer(buffer, size);'''
    new = '''    if(!isCDC_Connected()) {
        if(tx_timeout_ms == 0) {
            xSemaphoreGive(tx_lock);
            return 0; // caller retains every byte; never overwrite queued TX
        }
        // just pop/push RingBuffer and apply FIFO policy
        flushTXBuffer(buffer, size);'''
    anchor = '            while(connected && to_send){'
    replacement = '''            if(tx_timeout_ms == 0) {
                xSemaphoreGive(tx_lock);
                return so_far; // one enqueue only, including a capacity race
            }
''' + anchor
    if any(source.count(s) != 1 for s in (old, anchor, signature, lock_anchor)):
        raise RuntimeError('HWCDC source changed; re-audit the FIX1 try-write patch')
    return source.replace(signature, guarded).replace(lock_anchor, lock_guard).replace(old, new).replace(anchor, replacement)


def install(env):
    def middleware(build_env, node):
        if Path(node.get_abspath()).name != 'HWCDC.cpp':
            return node
        target = Path(build_env.subst('$BUILD_DIR'))/'fix1_hwcdc'/'HWCDC.cpp'
        target.parent.mkdir(parents=True, exist_ok=True)
        source = Path(node.srcnode().get_abspath()).read_text(encoding='utf-8')
        if hashlib.sha256(source.encode()).hexdigest() != 'd0a8ca606c2729c8522a041113285dbf27033c22a5a6af8649a7305ffe84c449':
            raise RuntimeError('Unaudited HWCDC version; FIX1 requires framework 3.20017.241212+sha.dcc1105b')
        text = patched(source)
        if not target.exists() or target.read_text(encoding='utf-8') != text:
            target.write_text(text, encoding='utf-8')
        return build_env.File(str(target.resolve()))
    env.AddBuildMiddleware(middleware)


if 'Import' in globals():
    Import('env')
    install(env)
