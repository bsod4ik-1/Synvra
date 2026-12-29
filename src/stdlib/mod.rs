use std::collections::HashSet;

use crate::ast::Module;
use crate::lexer::Lexer;
use crate::parser::Parser as SynvraParser;

pub const STD_COL_SRC: &str = r#"
package std.col

class IntList:
    let items: [i32]
    let size: i32 = 0
    let cap: i32 = 16

    init(initialCap: i32 = 16):
        let c = initialCap > 4 ? initialCap : 4
        self.items = newIntArray(c)
        self.size = 0
        self.cap = c

    sync fn ensureCapacity(minCap: i32):
        if minCap <= self.cap:
            return
        let newCap = self.cap * 2
        if newCap < minCap:
            newCap = minCap
        let next = newIntArray(newCap)
        let old = self.items
        for i in 0..self.size:
            next[i] = old[i]
        self.items = next
        self.cap = newCap

    sync fn add(val: i32):
        let n = self.size
        self.ensureCapacity(n + 1)
        let arr = self.items
        arr[n] = val
        self.size = n + 1

    sync fn get(idx: i32) -> i32:
        let arr = self.items
        return arr[idx]

    sync fn set(idx: i32, val: i32):
        let arr = self.items
        arr[idx] = val

    sync fn pop() -> i32:
        let n = self.size
        if n <= 0:
            return 0
        let lastIdx = n - 1
        self.size = lastIdx
        let arr = self.items
        return arr[lastIdx]

    sync fn indexOf(val: i32) -> i32:
        let arr = self.items
        let n = self.size
        for i in 0..n:
            if arr[i] == val:
                return i
        return -1

    sync fn contains(val: i32) -> bool:
        return self.indexOf(val) >= 0

    sync fn clear():
        self.size = 0

    sync fn len() -> i32:
        return self.size

    sync fn isEmpty() -> bool:
        return self.size == 0

class FloatList:
    let items: [f32]
    let size: i32 = 0
    let cap: i32 = 16

    init(initialCap: i32 = 16):
        let c = initialCap > 4 ? initialCap : 4
        self.items = newFloatArray(c)
        self.size = 0
        self.cap = c

    sync fn ensureCapacity(minCap: i32):
        if minCap <= self.cap:
            return
        let newCap = self.cap * 2
        if newCap < minCap:
            newCap = minCap
        let next = newFloatArray(newCap)
        let old = self.items
        for i in 0..self.size:
            next[i] = old[i]
        self.items = next
        self.cap = newCap

    sync fn add(val: f32):
        let n = self.size
        self.ensureCapacity(n + 1)
        let arr = self.items
        arr[n] = val
        self.size = n + 1

    sync fn get(idx: i32) -> f32:
        let arr = self.items
        return arr[idx]

    sync fn set(idx: i32, val: f32):
        let arr = self.items
        arr[idx] = val

    sync fn pop() -> f32:
        let n = self.size
        if n <= 0:
            return 0.0
        let lastIdx = n - 1
        self.size = lastIdx
        let arr = self.items
        return arr[lastIdx]

    sync fn clear():
        self.size = 0

    sync fn len() -> i32:
        return self.size

    sync fn isEmpty() -> bool:
        return self.size == 0

class IntIntMap:
    let keys: [i32]
    let vals: [i32]
    let states: [i32]
    let size: i32 = 0
    let used: i32 = 0
    let cap: i32 = 32
    let mask: i32 = 31

    init(initialCap: i32 = 32):
        let c = 16
        while c < initialCap:
            c = c * 2
        self.keys = newIntArray(c)
        self.vals = newIntArray(c)
        self.states = newIntArray(c)
        self.size = 0
        self.used = 0
        self.cap = c
        self.mask = c - 1

    static inline sync fn mixHash(k: i32) -> i32:
        let h = k ^ (k >>> 16)
        let h2 = h * 0x45d9f3b
        return h2 ^ (h2 >>> 16)

    sync fn rehash(newCap: i32):
        let oldKeys = self.keys
        let oldVals = self.vals
        let oldStates = self.states
        let oldCap = self.cap
        self.keys = newIntArray(newCap)
        self.vals = newIntArray(newCap)
        self.states = newIntArray(newCap)
        self.cap = newCap
        self.mask = newCap - 1
        self.size = 0
        self.used = 0
        for i in 0..oldCap:
            if oldStates[i] == 1:
                self.put(oldKeys[i], oldVals[i])

    sync fn put(key: i32, val: i32):
        if (self.used + 1) * 10 >= self.cap * 7:
            let nextCap = (self.size + 1) * 10 >= self.cap * 7 ? self.cap * 2 : self.cap
            self.rehash(nextCap)
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let vs = self.vals
        let st = self.states
        let firstTomb = -1
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                if firstTomb >= 0:
                    ks[firstTomb] = key
                    vs[firstTomb] = val
                    st[firstTomb] = 1
                else:
                    ks[idx] = key
                    vs[idx] = val
                    st[idx] = 1
                    self.used = self.used + 1
                self.size = self.size + 1
                return
            elif s == 2:
                if firstTomb < 0:
                    firstTomb = idx
            elif ks[idx] == key:
                vs[idx] = val
                return
            idx = (idx + 1) & m
            probes = probes + 1
        if firstTomb >= 0:
            ks[firstTomb] = key
            vs[firstTomb] = val
            st[firstTomb] = 1
            self.size = self.size + 1
            return
        self.rehash(self.cap * 2)
        self.put(key, val)

    sync fn get(key: i32, defaultVal: i32 = 0) -> i32:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let vs = self.vals
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return defaultVal
            if s == 1 and ks[idx] == key:
                return vs[idx]
            idx = (idx + 1) & m
            probes = probes + 1
        return defaultVal

    sync fn containsKey(key: i32) -> bool:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return false
            if s == 1 and ks[idx] == key:
                return true
            idx = (idx + 1) & m
            probes = probes + 1
        return false

    sync fn remove(key: i32) -> bool:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return false
            if s == 1 and ks[idx] == key:
                st[idx] = 2
                self.size = self.size - 1
                return true
            idx = (idx + 1) & m
            probes = probes + 1
        return false

    sync fn clear():
        let st = self.states
        for i in 0..self.cap:
            st[i] = 0
        self.size = 0

    sync fn len() -> i32:
        return self.size

class IntObjMap:
    let keys: [i32]
    let vals: [Object]
    let states: [i32]
    let size: i32 = 0
    let used: i32 = 0
    let cap: i32 = 32
    let mask: i32 = 31

    init(initialCap: i32 = 32):
        let c = 16
        while c < initialCap:
            c = c * 2
        self.keys = newIntArray(c)
        self.vals = newObjectArray(c)
        self.states = newIntArray(c)
        self.size = 0
        self.used = 0
        self.cap = c
        self.mask = c - 1

    sync fn rehash(newCap: i32):
        let oldKeys = self.keys
        let oldVals = self.vals
        let oldStates = self.states
        let oldCap = self.cap
        self.keys = newIntArray(newCap)
        self.vals = newObjectArray(newCap)
        self.states = newIntArray(newCap)
        self.cap = newCap
        self.mask = newCap - 1
        self.size = 0
        self.used = 0
        for i in 0..oldCap:
            if oldStates[i] == 1:
                self.put(oldKeys[i], oldVals[i])

    sync fn put(key: i32, val: Object):
        if (self.used + 1) * 10 >= self.cap * 7:
            let nextCap = (self.size + 1) * 10 >= self.cap * 7 ? self.cap * 2 : self.cap
            self.rehash(nextCap)
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let vs = self.vals
        let st = self.states
        let firstTomb = -1
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                if firstTomb >= 0:
                    ks[firstTomb] = key
                    vs[firstTomb] = val
                    st[firstTomb] = 1
                else:
                    ks[idx] = key
                    vs[idx] = val
                    st[idx] = 1
                    self.used = self.used + 1
                self.size = self.size + 1
                return
            elif s == 2:
                if firstTomb < 0:
                    firstTomb = idx
            elif ks[idx] == key:
                vs[idx] = val
                return
            idx = (idx + 1) & m
            probes = probes + 1
        if firstTomb >= 0:
            ks[firstTomb] = key
            vs[firstTomb] = val
            st[firstTomb] = 1
            self.size = self.size + 1
            return
        self.rehash(self.cap * 2)
        self.put(key, val)

    sync fn get(key: i32) -> Object:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let vs = self.vals
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return null
            if s == 1 and ks[idx] == key:
                return vs[idx]
            idx = (idx + 1) & m
            probes = probes + 1
        return null

    sync fn containsKey(key: i32) -> bool:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return false
            if s == 1 and ks[idx] == key:
                return true
            idx = (idx + 1) & m
            probes = probes + 1
        return false

    sync fn remove(key: i32) -> bool:
        let m = self.mask
        let idx = IntIntMap.mixHash(key) & m
        let ks = self.keys
        let vs = self.vals
        let st = self.states
        let probes = 0
        let limit = self.cap
        while probes < limit:
            let s = st[idx]
            if s == 0:
                return false
            if s == 1 and ks[idx] == key:
                vs[idx] = null
                st[idx] = 2
                self.size = self.size - 1
                return true
            idx = (idx + 1) & m
            probes = probes + 1
        return false

    sync fn clear():
        let vs = self.vals
        let st = self.states
        for i in 0..self.cap:
            vs[i] = null
            st[i] = 0
        self.size = 0

    sync fn len() -> i32:
        return self.size

class LruCache:
    let keys: [Object]
    let vals: [Object]
    let stamps: [i32]
    let cap: i32 = 32
    let size: i32 = 0
    let clock: i32 = 0
    let hits: i32 = 0
    let misses: i32 = 0

    init(maxEntries: i32 = 32):
        let c = maxEntries > 2 ? maxEntries : 2
        self.keys = newObjectArray(c)
        self.vals = newObjectArray(c)
        self.stamps = newIntArray(c)
        self.cap = c
        self.size = 0
        self.clock = 0
        self.hits = 0
        self.misses = 0

    sync fn get(key: Object) -> Object:
        if key == null:
            return null
        let ks = self.keys
        let vs = self.vals
        let st = self.stamps
        let n = self.size
        for i in 0..n:
            let k = ks[i]
            if k != null and k.equals(key):
                self.clock = self.clock + 1
                st[i] = self.clock
                self.hits = self.hits + 1
                return vs[i]
        self.misses = self.misses + 1
        return null

    sync fn put(key: Object, val: Object):
        if key == null:
            return
        let ks = self.keys
        let vs = self.vals
        let st = self.stamps
        let n = self.size
        self.clock = self.clock + 1
        let now = self.clock
        for i in 0..n:
            let k = ks[i]
            if k != null and k.equals(key):
                vs[i] = val
                st[i] = now
                return
        if n < self.cap:
            ks[n] = key
            vs[n] = val
            st[n] = now
            self.size = n + 1
            return
        let oldestIdx = 0
        let oldestStamp = st[0]
        for i in 1..self.cap:
            if st[i] < oldestStamp:
                oldestStamp = st[i]
                oldestIdx = i
        ks[oldestIdx] = key
        vs[oldestIdx] = val
        st[oldestIdx] = now

    sync fn clear():
        let ks = self.keys
        let vs = self.vals
        let st = self.stamps
        for i in 0..self.cap:
            ks[i] = null
            vs[i] = null
            st[i] = 0
        self.size = 0

    sync fn len() -> i32:
        return self.size

    sync fn hitCount() -> i32:
        return self.hits

    sync fn missCount() -> i32:
        return self.misses

class RingBuffer:
    let buf: [Object]
    let cap: i32 = 64
    let head: i32 = 0
    let count: i32 = 0

    init(capacity: i32 = 64):
        let c = capacity > 1 ? capacity : 1
        self.buf = newObjectArray(c)
        self.cap = c
        self.head = 0
        self.count = 0

    sync fn push(item: Object):
        let b = self.buf
        let c = self.cap
        let idx = (self.head + self.count) % c
        if self.count < c:
            b[idx] = item
            self.count = self.count + 1
        else:
            b[self.head] = item
            self.head = (self.head + 1) % c

    sync fn get(idx: i32) -> Object:
        if idx < 0 or idx >= self.count:
            return null
        let b = self.buf
        let realIdx = (self.head + idx) % self.cap
        return b[realIdx]

    sync fn latest() -> Object:
        if self.count == 0:
            return null
        return self.get(self.count - 1)

    sync fn clear():
        let b = self.buf
        for i in 0..self.cap:
            b[i] = null
        self.head = 0
        self.count = 0

    sync fn len() -> i32:
        return self.count

    sync fn isFull() -> bool:
        return self.count == self.cap
"#;

pub const STD_REFLECT_SRC: &str = r#"
package std.reflect

import java.lang.reflect.Field as JField
import java.lang.reflect.Method as JMethod

object Reflect:
    inline sync fn getField(target: Object, name: String) -> Object:
        return SynvraBridge.getField(target, name)

    inline sync fn setField(target: Object, name: String, value: Object) -> bool:
        return SynvraBridge.setField(target, name, value)

    inline sync fn getStaticField(className: String, name: String) -> Object:
        return SynvraBridge.getField(className, name)

    inline sync fn setStaticField(className: String, name: String, value: Object) -> bool:
        return SynvraBridge.setField(className, name, value)

    sync fn getInt(target: Object, name: String, fallback: i32 = 0) -> i32:
        if target == null:
            return fallback
        let raw = SynvraBridge.getField(target, name)
        if raw is Number:
            let n = raw as Number
            return n.intValue()
        return fallback

    sync fn getFloat(target: Object, name: String, fallback: f32 = 0.0) -> f32:
        if target == null:
            return fallback
        let raw = SynvraBridge.getField(target, name)
        if raw is Number:
            let n = raw as Number
            return n.floatValue()
        return fallback

    sync fn getBool(target: Object, name: String, fallback: bool = false) -> bool:
        if target == null:
            return fallback
        let raw = SynvraBridge.getField(target, name)
        if raw is Boolean:
            let b = raw as Boolean
            return b.booleanValue()
        return fallback

    sync fn call0(target: Object, method: String) -> Object:
        return SynvraBridge.callMethod(target, method, [])

    sync fn call1(target: Object, method: String, a0: Object) -> Object:
        return SynvraBridge.callMethod(target, method, [a0])

    sync fn call2(target: Object, method: String, a0: Object, a1: Object) -> Object:
        return SynvraBridge.callMethod(target, method, [a0, a1])

    sync fn unwrapChain(root: Object, f1: String, f2: String = "", f3: String = "") -> Object:
        if root == null:
            return null
        let cur = SynvraBridge.getField(root, f1)
        if cur == null or f2.isEmpty():
            return cur
        cur = SynvraBridge.getField(cur, f2)
        if cur == null or f3.isEmpty():
            return cur
        return SynvraBridge.getField(cur, f3)

    sync fn className(target: Object) -> String:
        if target == null:
            return "null"
        return target.getClass().getName()

    sync fn simpleName(target: Object) -> String:
        if target == null:
            return "null"
        return target.getClass().getSimpleName()

    sync fn findFieldByTypeName(target: Object, typeSubstring: String) -> Object:
        if target == null:
            return null
        try:
            let cls: Class = target.getClass()
            while cls != null:
                let fields = cls.getDeclaredFields()
                let n = fields.length
                for i in 0..n:
                    let f = fields[i] as? JField
                    if f != null:
                        let tname = f.getType().getName()
                        if tname.contains(typeSubstring):
                            f.setAccessible(true)
                            return f.get(target)
                cls = cls.getSuperclass()
        catch e:
            return null
        return null

    sync fn invokeByReturnTypeName(target: Object, returnTypeSubstring: String) -> Object:
        if target == null:
            return null
        try:
            let cls: Class = target.getClass()
            while cls != null:
                let methods = cls.getDeclaredMethods()
                let n = methods.length
                for i in 0..n:
                    let m = methods[i] as? JMethod
                    if m != null and m.getParameterCount() == 0:
                        let rname = m.getReturnType().getName()
                        if rname.contains(returnTypeSubstring):
                            m.setAccessible(true)
                            return m.invoke(target, [])
                cls = cls.getSuperclass()
        catch e:
            return null
        return null
"#;

pub const STD_BENCH_SRC: &str = r#"
package std.bench

object Bench:
    let FRAME_BUDGET_60FPS_US: i32 = 16666
    let FRAME_BUDGET_120FPS_US: i32 = 8333
    let totalSamples: i32 = 0
    let totalElapsedUs: i32 = 0
    let maxElapsedUs: i32 = 0
    let lastElapsedUs: i32 = 0
    let budgetBreaches60: i32 = 0
    let budgetBreaches120: i32 = 0

    inline sync fn nowNs() -> i64:
        return System.nanoTime()

    inline sync fn nowUs() -> i64:
        return System.nanoTime() / 1000

    inline sync fn nowMs() -> i64:
        return System.currentTimeMillis()

    sync fn recordUs(elapsedUs: i32) -> i32:
        let us = elapsedUs >= 0 ? elapsedUs : 0
        lastElapsedUs = us
        totalSamples = totalSamples + 1
        totalElapsedUs = totalElapsedUs + us
        if us > maxElapsedUs:
            maxElapsedUs = us
        if us > FRAME_BUDGET_60FPS_US:
            budgetBreaches60 = budgetBreaches60 + 1
        if us > FRAME_BUDGET_120FPS_US:
            budgetBreaches120 = budgetBreaches120 + 1
        return us

    sync fn endMeasureUs(startNs: i64, label: String = "") -> i32:
        let elapsedNs = System.nanoTime() - startNs
        let elapsedUs = elapsedNs > 0 ? ((elapsedNs / 1000) as i32) : 0
        return Bench.recordUs(elapsedUs)

    sync fn avgElapsedUs() -> i32:
        if totalSamples <= 0:
            return 0
        return totalElapsedUs / totalSamples

    inline sync fn isJank60(elapsedUs: i32) -> bool:
        return elapsedUs > 16666

    inline sync fn isJank120(elapsedUs: i32) -> bool:
        return elapsedUs > 8333

    sync fn resetStats():
        totalSamples = 0
        totalElapsedUs = 0
        maxElapsedUs = 0
        lastElapsedUs = 0
        budgetBreaches60 = 0
        budgetBreaches120 = 0

    sync fn summary(label: String = "Bench") -> String:
        let avg = Bench.avgElapsedUs()
        return f"[{label}] samples={totalSamples} avg={avg}us max={maxElapsedUs}us jank120={budgetBreaches120}"
"#;

pub const STD_GFX_SRC: &str = r#"
package std.gfx

import android.content.res.Resources
import android.util.DisplayMetrics
import android.graphics: Canvas, Paint, Path, Shader, Bitmap, BitmapShader, LinearGradient, RadialGradient, Matrix, Rect, RectF, PorterDuff, PorterDuffColorFilter

value struct ColorVal:
    let argb: i32

    inline sync fn alpha() -> i32 = (self.argb >>> 24) & 255
    inline sync fn red() -> i32 = (self.argb >>> 16) & 255
    inline sync fn green() -> i32 = (self.argb >>> 8) & 255
    inline sync fn blue() -> i32 = self.argb & 255

object ColorUtils:
    inline sync fn clampChannel(v: i32) -> i32:
        return v < 0 ? 0 : (v > 255 ? 255 : v)

    inline sync fn alpha(c: i32) -> i32:
        return (c >>> 24) & 255

    inline sync fn red(c: i32) -> i32:
        return (c >>> 16) & 255

    inline sync fn green(c: i32) -> i32:
        return (c >>> 8) & 255

    inline sync fn blue(c: i32) -> i32:
        return c & 255

    inline sync fn argb(a: i32, r: i32, g: i32, b: i32) -> i32:
        return ((a & 255) << 24) | ((r & 255) << 16) | ((g & 255) << 8) | (b & 255)

    inline sync fn rgb(r: i32, g: i32, b: i32) -> i32:
        return (255 << 24) | ((r & 255) << 16) | ((g & 255) << 8) | (b & 255)

    inline sync fn withAlpha(color: i32, a: i32) -> i32:
        let ca = a < 0 ? 0 : (a > 255 ? 255 : a)
        return (color & 0x00FFFFFF) | (ca << 24)

    sync fn multAlpha(color: i32, factorPermille: i32) -> i32:
        let a = ((color >>> 24) & 255) * factorPermille / 1000
        return ColorUtils.withAlpha(color, a)

    sync fn withAlphaFactor(color: i32, factor: f32) -> i32:
        let baseA = ((color >>> 24) & 255) as f32
        let nextA = Math.round(baseA * factor)
        return ColorUtils.withAlpha(color, nextA)

    inline sync fn lerpChannel(c0: i32, c1: i32, permille: i32) -> i32:
        return c0 + ((c1 - c0) * permille) / 1000

    sync fn lerp(startColor: i32, endColor: i32, t: f32) -> i32:
        let tc = t < 0.0 ? 0.0 : (t > 1.0 ? 1.0 : t)
        let p = Math.round(tc * 1000.0)
        let a = ColorUtils.lerpChannel((startColor >>> 24) & 255, (endColor >>> 24) & 255, p)
        let r = ColorUtils.lerpChannel((startColor >>> 16) & 255, (endColor >>> 16) & 255, p)
        let g = ColorUtils.lerpChannel((startColor >>> 8) & 255, (endColor >>> 8) & 255, p)
        let b = ColorUtils.lerpChannel(startColor & 255, endColor & 255, p)
        return ColorUtils.argb(a, r, g, b)

    sync fn lerpPermille(startColor: i32, endColor: i32, permille: i32) -> i32:
        let p = permille < 0 ? 0 : (permille > 1000 ? 1000 : permille)
        let a = ColorUtils.lerpChannel((startColor >>> 24) & 255, (endColor >>> 24) & 255, p)
        let r = ColorUtils.lerpChannel((startColor >>> 16) & 255, (endColor >>> 16) & 255, p)
        let g = ColorUtils.lerpChannel((startColor >>> 8) & 255, (endColor >>> 8) & 255, p)
        let b = ColorUtils.lerpChannel(startColor & 255, endColor & 255, p)
        return ColorUtils.argb(a, r, g, b)

    sync fn compositeOver(fg: i32, bg: i32) -> i32:
        let fgA = (fg >>> 24) & 255
        if fgA >= 255:
            return fg
        if fgA <= 0:
            return bg
        let bgA = (bg >>> 24) & 255
        let invFgA = 255 - fgA
        let outA = fgA + (bgA * invFgA) / 255
        if outA <= 0:
            return 0
        let fgR = (fg >>> 16) & 255
        let fgG = (fg >>> 8) & 255
        let fgB = fg & 255
        let bgR = (bg >>> 16) & 255
        let bgG = (bg >>> 8) & 255
        let bgB = bg & 255
        let r = (fgR * fgA + (bgR * bgA * invFgA) / 255) / outA
        let g = (fgG * fgA + (bgG * bgA * invFgA) / 255) / outA
        let b = (fgB * fgA + (bgB * bgA * invFgA) / 255) / outA
        return ColorUtils.argb(outA, r, g, b)

    sync fn blendMultiply(c1: i32, c2: i32) -> i32:
        let a = ((c1 >>> 24) & 255)
        let r = (((c1 >>> 16) & 255) * ((c2 >>> 16) & 255)) / 255
        let g = (((c1 >>> 8) & 255) * ((c2 >>> 8) & 255)) / 255
        let b = ((c1 & 255) * (c2 & 255)) / 255
        return ColorUtils.argb(a, r, g, b)

    sync fn blendScreen(c1: i32, c2: i32) -> i32:
        let a = ((c1 >>> 24) & 255)
        let r = 255 - ((255 - ((c1 >>> 16) & 255)) * (255 - ((c2 >>> 16) & 255))) / 255
        let g = 255 - ((255 - ((c1 >>> 8) & 255)) * (255 - ((c2 >>> 8) & 255))) / 255
        let b = 255 - ((255 - (c1 & 255)) * (255 - (c2 & 255))) / 255
        return ColorUtils.argb(a, r, g, b)

    sync fn blendOverlayChannel(b: i32, s: i32) -> i32:
        if b < 128:
            return (2 * b * s) / 255
        return 255 - (2 * (255 - b) * (255 - s)) / 255

    sync fn blendOverlay(baseColor: i32, blendColor: i32) -> i32:
        let a = (baseColor >>> 24) & 255
        let r = ColorUtils.blendOverlayChannel((baseColor >>> 16) & 255, (blendColor >>> 16) & 255)
        let g = ColorUtils.blendOverlayChannel((baseColor >>> 8) & 255, (blendColor >>> 8) & 255)
        let b = ColorUtils.blendOverlayChannel(baseColor & 255, blendColor & 255)
        return ColorUtils.argb(a, r, g, b)

    sync fn blendAdditive(c1: i32, c2: i32) -> i32:
        let a = (c1 >>> 24) & 255
        let r = ColorUtils.clampChannel(((c1 >>> 16) & 255) + ((c2 >>> 16) & 255))
        let g = ColorUtils.clampChannel(((c1 >>> 8) & 255) + ((c2 >>> 8) & 255))
        let b = ColorUtils.clampChannel((c1 & 255) + (c2 & 255))
        return ColorUtils.argb(a, r, g, b)

    sync fn luminancePermille(color: i32) -> i32:
        let r = (color >>> 16) & 255
        let g = (color >>> 8) & 255
        let b = color & 255
        return (r * 2126 + g * 7152 + b * 722) / 2550

    sync fn luminance(color: i32) -> f32:
        return (ColorUtils.luminancePermille(color) as f32) / 1000.0

    inline sync fn isDark(color: i32) -> bool:
        return ColorUtils.luminancePermille(color) < 460

    inline sync fn isLight(color: i32) -> bool:
        return ColorUtils.luminancePermille(color) >= 460

    sync fn contrastRatioPermille(fg: i32, bg: i32) -> i32:
        let l1 = ColorUtils.luminancePermille(fg) + 50
        let l2 = ColorUtils.luminancePermille(bg) + 50
        if l1 > l2:
            return (l1 * 1000) / l2
        return (l2 * 1000) / l1

    sync fn onColorFor(bgColor: i32) -> i32:
        if ColorUtils.isDark(bgColor):
            return 0xFFF5F5F7
        return 0xFF1C1B1F

    sync fn adaptiveStrokeFor(bgColor: i32, alpha: i32 = 42) -> i32:
        if ColorUtils.isDark(bgColor):
            return ColorUtils.withAlpha(0xFFFFFFFF, alpha)
        return ColorUtils.withAlpha(0xFF000000, alpha)

    sync fn adaptiveScrimFor(bgColor: i32, alpha: i32 = 108) -> i32:
        if ColorUtils.isDark(bgColor):
            return ColorUtils.withAlpha(0xFF10131A, alpha)
        return ColorUtils.withAlpha(0xFFFFFFFF, alpha)

    sync fn lighten(color: i32, permille: i32) -> i32:
        let a = (color >>> 24) & 255
        let white = ColorUtils.withAlpha(0xFFFFFFFF, a)
        return ColorUtils.lerpPermille(color, white, permille)

    sync fn darken(color: i32, permille: i32) -> i32:
        let a = (color >>> 24) & 255
        let black = ColorUtils.withAlpha(0xFF000000, a)
        return ColorUtils.lerpPermille(color, black, permille)

    sync fn tone(seedColor: i32, toneValue: i32) -> i32:
        let t = toneValue < 0 ? 0 : (toneValue > 100 ? 100 : toneValue)
        if t == 0:
            return 0xFF000000
        if t == 100:
            return 0xFFFFFFFF
        let opaque = ColorUtils.withAlpha(seedColor, 255)
        if t < 50:
            let p = (t * 1000) / 50
            return ColorUtils.lerpPermille(0xFF000000, opaque, p)
        let p = ((t - 50) * 1000) / 50
        return ColorUtils.lerpPermille(opaque, 0xFFFFFFFF, p)

    sync fn harmonize(designColor: i32, sourceColor: i32, shiftPermille: i32 = 180) -> i32:
        return ColorUtils.lerpPermille(designColor, sourceColor, shiftPermille)

    sync fn tintForGlass(surfaceColor: i32, accentColor: i32, glassAlpha: i32 = 76) -> i32:
        let harmonized = ColorUtils.lerpPermille(surfaceColor, accentColor, 160)
        return ColorUtils.withAlpha(harmonized, glassAlpha)

struct MD3ColorScheme:
    let primary: i32
    let onPrimary: i32
    let primaryContainer: i32
    let onPrimaryContainer: i32
    let inversePrimary: i32
    let secondary: i32
    let onSecondary: i32
    let secondaryContainer: i32
    let onSecondaryContainer: i32
    let tertiary: i32
    let onTertiary: i32
    let tertiaryContainer: i32
    let onTertiaryContainer: i32
    let background: i32
    let onBackground: i32
    let surface: i32
    let onSurface: i32
    let surfaceVariant: i32
    let onSurfaceVariant: i32
    let surfaceTint: i32
    let inverseSurface: i32
    let inverseOnSurface: i32
    let error: i32
    let onError: i32
    let errorContainer: i32
    let onErrorContainer: i32
    let outline: i32
    let outlineVariant: i32
    let scrim: i32
    let surfaceContainerLowest: i32
    let surfaceContainerLow: i32
    let surfaceContainer: i32
    let surfaceContainerHigh: i32
    let surfaceContainerHighest: i32
    let isDark: bool

object MD3Tokens:
    let STATE_HOVER_ALPHA: i32 = 20
    let STATE_FOCUS_ALPHA: i32 = 31
    let STATE_PRESS_ALPHA: i32 = 31
    let STATE_DRAG_ALPHA: i32 = 41
    let DISABLED_CONTAINER_ALPHA: i32 = 31
    let DISABLED_CONTENT_ALPHA: i32 = 97

    let CORNER_NONE_DP: f32 = 0.0
    let CORNER_EXTRA_SMALL_DP: f32 = 4.0
    let CORNER_SMALL_DP: f32 = 8.0
    let CORNER_MEDIUM_DP: f32 = 12.0
    let CORNER_LARGE_DP: f32 = 16.0
    let CORNER_EXTRA_LARGE_DP: f32 = 28.0
    let CORNER_FULL_DP: f32 = 999.0

    let ELEVATION_LEVEL0_DP: f32 = 0.0
    let ELEVATION_LEVEL1_DP: f32 = 1.0
    let ELEVATION_LEVEL2_DP: f32 = 3.0
    let ELEVATION_LEVEL3_DP: f32 = 6.0
    let ELEVATION_LEVEL4_DP: f32 = 8.0
    let ELEVATION_LEVEL5_DP: f32 = 12.0

    sync fn elevationTintPermille(level: i32) -> i32:
        if level <= 0:
            return 0
        if level == 1:
            return 50
        if level == 2:
            return 80
        if level == 3:
            return 110
        if level == 4:
            return 120
        return 140

    sync fn surfaceAtLevel(surface: i32, primaryTint: i32, level: i32) -> i32:
        let permille = MD3Tokens.elevationTintPermille(level)
        if permille <= 0:
            return surface
        return ColorUtils.lerpPermille(surface, primaryTint, permille)

    sync fn surfaceAtElevationDp(surface: i32, primaryTint: i32, dp: f32) -> i32:
        if dp <= 0.0:
            return surface
        let permille = 140
        if dp <= 1.0:
            permille = 50
        elif dp <= 3.0:
            permille = 80
        elif dp <= 6.0:
            permille = 110
        elif dp <= 8.0:
            permille = 120
        return ColorUtils.lerpPermille(surface, primaryTint, permille)

    inline sync fn stateLayerColor(contentColor: i32, stateAlpha: i32) -> i32:
        return ColorUtils.withAlpha(contentColor, stateAlpha)

    sync fn applyStateLayer(containerColor: i32, contentColor: i32, stateAlpha: i32) -> i32:
        let overlay = ColorUtils.withAlpha(contentColor, stateAlpha)
        return ColorUtils.compositeOver(overlay, containerColor)

    sync fn hoverSurface(containerColor: i32, contentColor: i32) -> i32:
        return MD3Tokens.applyStateLayer(containerColor, contentColor, STATE_HOVER_ALPHA)

    sync fn pressSurface(containerColor: i32, contentColor: i32) -> i32:
        return MD3Tokens.applyStateLayer(containerColor, contentColor, STATE_PRESS_ALPHA)

    sync fn focusSurface(containerColor: i32, contentColor: i32) -> i32:
        return MD3Tokens.applyStateLayer(containerColor, contentColor, STATE_FOCUS_ALPHA)

    sync fn dynamicDarkScheme(seedColor: i32) -> MD3ColorScheme:
        let neutralSeed = ColorUtils.lerpPermille(0xFF1C1B1F, seedColor, 80)
        let neutralVarSeed = ColorUtils.lerpPermille(0xFF49454F, seedColor, 160)
        let secSeed = ColorUtils.lerpPermille(seedColor, 0xFFCCC2DC, 420)
        let tertSeed = ColorUtils.lerpPermille(seedColor, 0xFFEFB8C8, 520)
        let primary = ColorUtils.tone(seedColor, 80)
        return MD3ColorScheme(
            primary,
            ColorUtils.tone(seedColor, 20),
            ColorUtils.tone(seedColor, 30),
            ColorUtils.tone(seedColor, 90),
            ColorUtils.tone(seedColor, 40),
            ColorUtils.tone(secSeed, 80),
            ColorUtils.tone(secSeed, 20),
            ColorUtils.tone(secSeed, 30),
            ColorUtils.tone(secSeed, 90),
            ColorUtils.tone(tertSeed, 80),
            ColorUtils.tone(tertSeed, 20),
            ColorUtils.tone(tertSeed, 30),
            ColorUtils.tone(tertSeed, 90),
            ColorUtils.tone(neutralSeed, 6),
            ColorUtils.tone(neutralSeed, 90),
            ColorUtils.tone(neutralSeed, 6),
            ColorUtils.tone(neutralSeed, 90),
            ColorUtils.tone(neutralVarSeed, 30),
            ColorUtils.tone(neutralVarSeed, 80),
            primary,
            ColorUtils.tone(neutralSeed, 90),
            ColorUtils.tone(neutralSeed, 20),
            0xFFF2B8B5,
            0xFF601410,
            0xFF8C1D18,
            0xFFF9DEDC,
            ColorUtils.tone(neutralVarSeed, 60),
            ColorUtils.tone(neutralVarSeed, 30),
            0xFF000000,
            ColorUtils.tone(neutralSeed, 4),
            ColorUtils.tone(neutralSeed, 10),
            ColorUtils.tone(neutralSeed, 12),
            ColorUtils.tone(neutralSeed, 17),
            ColorUtils.tone(neutralSeed, 22),
            true
        )

    sync fn dynamicLightScheme(seedColor: i32) -> MD3ColorScheme:
        let neutralSeed = ColorUtils.lerpPermille(0xFFFFFBFE, seedColor, 60)
        let neutralVarSeed = ColorUtils.lerpPermille(0xFFE7E0EC, seedColor, 140)
        let secSeed = ColorUtils.lerpPermille(seedColor, 0xFF625B71, 420)
        let tertSeed = ColorUtils.lerpPermille(seedColor, 0xFF7D5260, 520)
        let primary = ColorUtils.tone(seedColor, 40)
        return MD3ColorScheme(
            primary,
            0xFFFFFFFF,
            ColorUtils.tone(seedColor, 90),
            ColorUtils.tone(seedColor, 10),
            ColorUtils.tone(seedColor, 80),
            ColorUtils.tone(secSeed, 40),
            0xFFFFFFFF,
            ColorUtils.tone(secSeed, 90),
            ColorUtils.tone(secSeed, 10),
            ColorUtils.tone(tertSeed, 40),
            0xFFFFFFFF,
            ColorUtils.tone(tertSeed, 90),
            ColorUtils.tone(tertSeed, 10),
            ColorUtils.tone(neutralSeed, 98),
            ColorUtils.tone(neutralSeed, 10),
            ColorUtils.tone(neutralSeed, 98),
            ColorUtils.tone(neutralSeed, 10),
            ColorUtils.tone(neutralVarSeed, 90),
            ColorUtils.tone(neutralVarSeed, 30),
            primary,
            ColorUtils.tone(neutralSeed, 20),
            ColorUtils.tone(neutralSeed, 95),
            0xFFB3261E,
            0xFFFFFFFF,
            0xFFF9DEDC,
            0xFF410E0B,
            ColorUtils.tone(neutralVarSeed, 50),
            ColorUtils.tone(neutralVarSeed, 80),
            0xFF000000,
            0xFFFFFFFF,
            ColorUtils.tone(neutralSeed, 96),
            ColorUtils.tone(neutralSeed, 94),
            ColorUtils.tone(neutralSeed, 92),
            ColorUtils.tone(neutralSeed, 90),
            false
        )

    sync fn dynamicScheme(seedColor: i32, isDark: bool) -> MD3ColorScheme:
        if isDark:
            return MD3Tokens.dynamicDarkScheme(seedColor)
        return MD3Tokens.dynamicLightScheme(seedColor)

    sync fn defaultDarkScheme() -> MD3ColorScheme:
        return MD3Tokens.dynamicDarkScheme(0xFF6750A4)

    sync fn defaultLightScheme() -> MD3ColorScheme:
        return MD3Tokens.dynamicLightScheme(0xFF6750A4)

object Easings:
    inline sync fn clamp(x: f32, lo: f32, hi: f32) -> f32:
        return x < lo ? lo : (x > hi ? hi : x)

    inline sync fn clamp01(x: f32) -> f32:
        return x < 0.0 ? 0.0 : (x > 1.0 ? 1.0 : x)

    inline sync fn clampInt(x: i32, lo: i32, hi: i32) -> i32:
        return x < lo ? lo : (x > hi ? hi : x)

    inline sync fn lerp(a: f32, b: f32, t: f32) -> f32:
        return a + (b - a) * t

    sync fn inverseLerp(a: f32, b: f32, v: f32) -> f32:
        let span = b - a
        if span == 0.0:
            return 0.0
        return Easings.clamp01((v - a) / span)

    sync fn remap(v: f32, inMin: f32, inMax: f32, outMin: f32, outMax: f32) -> f32:
        let t = Easings.inverseLerp(inMin, inMax, v)
        return Easings.lerp(outMin, outMax, t)

    sync fn smoothStep(t: f32) -> f32:
        let x = Easings.clamp01(t)
        return x * x * (3.0 - 2.0 * x)

    sync fn smootherStep(t: f32) -> f32:
        let x = Easings.clamp01(t)
        return x * x * x * (x * (x * 6.0 - 15.0) + 10.0)

    sync fn decelerateCubic(t: f32) -> f32:
        let inv = 1.0 - Easings.clamp01(t)
        return 1.0 - inv * inv * inv

    sync fn accelerateCubic(t: f32) -> f32:
        let x = Easings.clamp01(t)
        return x * x * x

    sync fn standard(t: f32) -> f32:
        let x = Easings.clamp01(t)
        if x < 0.5:
            return 4.0 * x * x * x
        let inv = -2.0 * x + 2.0
        return 1.0 - (inv * inv * inv) / 2.0

    sync fn emphasizedDecelerate(t: f32) -> f32:
        let inv = 1.0 - Easings.clamp01(t)
        return 1.0 - inv * inv * inv * inv

    sync fn emphasizedAccelerate(t: f32) -> f32:
        let x = Easings.clamp01(t)
        return x * x * x * x

    sync fn overshoot(t: f32, tension: f32 = 1.70158) -> f32:
        let x = Easings.clamp01(t) - 1.0
        return x * x * ((tension + 1.0) * x + tension) + 1.0

    sync fn springDamper(t: f32) -> f32:
        let x = Easings.clamp01(t)
        let inv = 1.0 - x
        return 1.0 - inv * inv * (1.0 - 0.35 * x)

object Units:
    sync fn density() -> f32:
        let res = Resources.getSystem()
        if res == null:
            return 2.75
        let dm = res.getDisplayMetrics()
        if dm == null:
            return 2.75
        return dm.density

    sync fn scaledDensity() -> f32:
        let res = Resources.getSystem()
        if res == null:
            return 2.75
        let dm = res.getDisplayMetrics()
        if dm == null:
            return 2.75
        return dm.scaledDensity

    sync fn dp(valDp: f32) -> i32:
        if valDp == 0.0:
            return 0
        return Math.round(valDp * Units.density())

    sync fn dpf(valDp: f32) -> f32:
        return valDp * Units.density()

    sync fn sp(valSp: f32) -> f32:
        return valSp * Units.scaledDensity()

    sync fn pxToDp(px: f32) -> f32:
        let d = Units.density()
        return d > 0.0 ? px / d : px

    sync fn displayWidth() -> i32:
        let res = Resources.getSystem()
        if res == null:
            return 1080
        let dm = res.getDisplayMetrics()
        return dm != null ? dm.widthPixels : 1080

    sync fn displayHeight() -> i32:
        let res = Resources.getSystem()
        if res == null:
            return 2400
        let dm = res.getDisplayMetrics()
        return dm != null ? dm.heightPixels : 2400

object PaintKit:
    sync fn fill(color: i32) -> Paint:
        let p = Paint(1)
        p.setStyle(Paint.Style.FILL)
        p.setColor(color)
        return p

    sync fn stroke(color: i32, widthPx: f32) -> Paint:
        let p = Paint(1)
        p.setStyle(Paint.Style.STROKE)
        p.setStrokeCap(Paint.Cap.ROUND)
        p.setStrokeJoin(Paint.Join.ROUND)
        p.setStrokeWidth(widthPx)
        p.setColor(color)
        return p

    sync fn strokeDp(color: i32, widthDp: f32) -> Paint:
        return PaintKit.stroke(color, Units.dpf(widthDp))

    sync fn bitmapPaint(alpha: i32 = 255) -> Paint:
        let p = Paint(3)
        p.setAntiAlias(true)
        p.setFilterBitmap(true)
        p.setDither(true)
        p.setAlpha(ColorUtils.clampChannel(alpha))
        return p

    sync fn configureFill(paint: Paint, color: i32):
        paint.setShader(null)
        paint.setColorFilter(null)
        paint.setStyle(Paint.Style.FILL)
        paint.setColor(color)

    sync fn configureStroke(paint: Paint, color: i32, widthPx: f32):
        paint.setShader(null)
        paint.setColorFilter(null)
        paint.setStyle(Paint.Style.STROKE)
        paint.setStrokeWidth(widthPx)
        paint.setColor(color)

    sync fn resetPaint(paint: Paint):
        paint.setShader(null)
        paint.setColorFilter(null)
        paint.setXfermode(null)
        paint.setAlpha(255)

object ShaderKit:
    sync fn bitmapClamp(bmp: Bitmap) -> BitmapShader:
        return BitmapShader(bmp, Shader.TileMode.CLAMP, Shader.TileMode.CLAMP)

    sync fn bitmapRepeat(bmp: Bitmap) -> BitmapShader:
        return BitmapShader(bmp, Shader.TileMode.REPEAT, Shader.TileMode.REPEAT)

    sync fn bitmapMirror(bmp: Bitmap) -> BitmapShader:
        return BitmapShader(bmp, Shader.TileMode.MIRROR, Shader.TileMode.MIRROR)

    sync fn linearVertical(topY: f32, bottomY: f32, topColor: i32, bottomColor: i32) -> LinearGradient:
        return LinearGradient(0.0, topY, 0.0, bottomY, topColor, bottomColor, Shader.TileMode.CLAMP)

    sync fn linearHorizontal(leftX: f32, rightX: f32, leftColor: i32, rightColor: i32) -> LinearGradient:
        return LinearGradient(leftX, 0.0, rightX, 0.0, leftColor, rightColor, Shader.TileMode.CLAMP)

    sync fn linearDiagonal(x0: f32, y0: f32, x1: f32, y1: f32, c0: i32, c1: i32) -> LinearGradient:
        return LinearGradient(x0, y0, x1, y1, c0, c1, Shader.TileMode.CLAMP)

    sync fn radialGlow(cx: f32, cy: f32, radius: f32, centerColor: i32, edgeColor: i32) -> RadialGradient:
        let safeR = radius > 1.0 ? radius : 1.0
        return RadialGradient(cx, cy, safeR, centerColor, edgeColor, Shader.TileMode.CLAMP)

    sync fn tintFilter(color: i32) -> PorterDuffColorFilter:
        return PorterDuffColorFilter(color, PorterDuff.Mode.SRC_ATOP)

    sync fn fitCoverMatrix(matrix: Matrix, srcW: i32, srcH: i32, dstW: i32, dstH: i32):
        matrix.reset()
        if srcW <= 0 or srcH <= 0 or dstW <= 0 or dstH <= 0:
            return
        let sx = (dstW as f32) / (srcW as f32)
        let sy = (dstH as f32) / (srcH as f32)
        matrix.setScale(sx, sy)

    sync fn translateScaleMatrix(matrix: Matrix, tx: f32, ty: f32, sx: f32, sy: f32):
        matrix.reset()
        matrix.setScale(sx, sy)
        matrix.postTranslate(tx, ty)

object PathKit:
    sync fn roundRect(outPath: Path, l: f32, t: f32, r: f32, b: f32, rx: f32, ry: f32):
        outPath.rewind()
        outPath.addRoundRect(l, t, r, b, rx, ry, Path.Direction.CW)

    sync fn pill(outPath: Path, l: f32, t: f32, r: f32, b: f32):
        let w = r - l
        let h = b - t
        let rad = (w < h ? w : h) * 0.5
        outPath.rewind()
        outPath.addRoundRect(l, t, r, b, rad, rad, Path.Direction.CW)

    sync fn circle(outPath: Path, cx: f32, cy: f32, radius: f32):
        outPath.rewind()
        outPath.addCircle(cx, cy, radius, Path.Direction.CW)

    sync fn squircle(outPath: Path, l: f32, t: f32, r: f32, b: f32, radius: f32):
        let w = r - l
        let h = b - t
        let maxR = (w < h ? w : h) * 0.5
        let rad = radius > maxR ? maxR : radius
        let k = rad * 0.22
        outPath.rewind()
        outPath.moveTo(l + rad, t)
        outPath.lineTo(r - rad, t)
        outPath.cubicTo(r - k, t, r, t + k, r, t + rad)
        outPath.lineTo(r, b - rad)
        outPath.cubicTo(r, b - k, r - k, b, r - rad, b)
        outPath.lineTo(l + rad, b)
        outPath.cubicTo(l + k, b, l, b - k, l, b - rad)
        outPath.lineTo(l, t + rad)
        outPath.cubicTo(l, t + k, l + k, t, l + rad, t)
        outPath.close()

    sync fn bubblePath(outPath: Path, l: f32, t: f32, r: f32, b: f32, radius: f32, isOut: bool):
        let w = r - l
        let h = b - t
        let maxR = (w < h ? w : h) * 0.5
        let rad = radius > maxR ? maxR : radius
        let tailRad = rad * 0.35
        let br = isOut ? tailRad : rad
        let bl = isOut ? rad : tailRad
        outPath.rewind()
        outPath.moveTo(l + rad, t)
        outPath.lineTo(r - rad, t)
        outPath.quadTo(r, t, r, t + rad)
        outPath.lineTo(r, b - br)
        outPath.quadTo(r, b, r - br, b)
        outPath.lineTo(l + bl, b)
        outPath.quadTo(l, b, l, b - bl)
        outPath.lineTo(l, t + rad)
        outPath.quadTo(l, t, l + rad, t)
        outPath.close()

object MD3Components:
    sync fn drawSurfaceCard(canvas: Canvas, paint: Paint, l: f32, t: f32, r: f32, b: f32, radius: f32, surfaceColor: i32, strokeColor: i32 = 0, strokeWidthPx: f32 = 0.0):
        PaintKit.configureFill(paint, surfaceColor)
        canvas.drawRoundRect(l, t, r, b, radius, radius, paint)
        if strokeColor != 0 and strokeWidthPx > 0.0:
            let half = strokeWidthPx * 0.5
            PaintKit.configureStroke(paint, strokeColor, strokeWidthPx)
            canvas.drawRoundRect(l + half, t + half, r - half, b - half, radius, radius, paint)
            paint.setStyle(Paint.Style.FILL)

    sync fn drawElevatedCard(canvas: Canvas, paint: Paint, l: f32, t: f32, r: f32, b: f32, radius: f32, scheme: MD3ColorScheme, elevationLevel: i32 = 1):
        let cardColor = MD3Tokens.surfaceAtLevel(scheme.surfaceContainerLow, scheme.surfaceTint, elevationLevel)
        let border = ColorUtils.withAlpha(scheme.outlineVariant, scheme.isDark ? 44 : 28)
        MD3Components.drawSurfaceCard(canvas, paint, l, t, r, b, radius, cardColor, border, Units.dpf(0.75))

    sync fn drawOutlinedCard(canvas: Canvas, paint: Paint, l: f32, t: f32, r: f32, b: f32, radius: f32, scheme: MD3ColorScheme):
        MD3Components.drawSurfaceCard(canvas, paint, l, t, r, b, radius, scheme.surface, scheme.outlineVariant, Units.dpf(1.0))

    sync fn drawGlassPath(canvas: Canvas, path: Path, shaderPaint: Paint, overlayPaint: Paint, shader: Shader, tintColor: i32, borderColor: i32 = 0, borderWidthPx: f32 = 0.0):
        shaderPaint.setStyle(Paint.Style.FILL)
        shaderPaint.setShader(shader)
        shaderPaint.setAlpha(255)
        canvas.drawPath(path, shaderPaint)
        shaderPaint.setShader(null)
        if ColorUtils.alpha(tintColor) > 0:
            PaintKit.configureFill(overlayPaint, tintColor)
            canvas.drawPath(path, overlayPaint)
        if borderColor != 0 and borderWidthPx > 0.0:
            PaintKit.configureStroke(overlayPaint, borderColor, borderWidthPx)
            canvas.drawPath(path, overlayPaint)
            overlayPaint.setStyle(Paint.Style.FILL)

    sync fn drawGlassRect(canvas: Canvas, shaderPaint: Paint, overlayPaint: Paint, l: f32, t: f32, r: f32, b: f32, radius: f32, shader: Shader, tintColor: i32, borderColor: i32 = 0, borderWidthPx: f32 = 0.0):
        shaderPaint.setStyle(Paint.Style.FILL)
        shaderPaint.setShader(shader)
        shaderPaint.setAlpha(255)
        canvas.drawRoundRect(l, t, r, b, radius, radius, shaderPaint)
        shaderPaint.setShader(null)
        if ColorUtils.alpha(tintColor) > 0:
            PaintKit.configureFill(overlayPaint, tintColor)
            canvas.drawRoundRect(l, t, r, b, radius, radius, overlayPaint)
        if borderColor != 0 and borderWidthPx > 0.0:
            let half = borderWidthPx * 0.5
            PaintKit.configureStroke(overlayPaint, borderColor, borderWidthPx)
            canvas.drawRoundRect(l + half, t + half, r - half, b - half, radius, radius, overlayPaint)
            overlayPaint.setStyle(Paint.Style.FILL)

    sync fn drawSelectionOverlay(canvas: Canvas, path: Path, paint: Paint, accentColor: i32, selectionProgress: f32 = 1.0):
        let p = Easings.smoothStep(selectionProgress)
        if p <= 0.0:
            return
        let fillAlpha = Math.round(52.0 * p)
        let strokeAlpha = Math.round(115.0 * p)
        PaintKit.configureFill(paint, ColorUtils.withAlpha(accentColor, fillAlpha))
        canvas.drawPath(path, paint)
        PaintKit.configureStroke(paint, ColorUtils.withAlpha(accentColor, strokeAlpha), Units.dpf(1.25))
        canvas.drawPath(path, paint)
        paint.setStyle(Paint.Style.FILL)

    sync fn drawPillChip(canvas: Canvas, paint: Paint, l: f32, t: f32, r: f32, b: f32, containerColor: i32, outlineColor: i32 = 0, isSelected: bool = false, stateAlpha: i32 = 0):
        let h = b - t
        let rad = h * 0.5
        let fill = stateAlpha > 0 ? MD3Tokens.applyStateLayer(containerColor, outlineColor != 0 ? outlineColor : 0xFFFFFFFF, stateAlpha) : containerColor
        PaintKit.configureFill(paint, fill)
        canvas.drawRoundRect(l, t, r, b, rad, rad, paint)
        if !isSelected and outlineColor != 0:
            let sw = Units.dpf(1.0)
            let half = sw * 0.5
            PaintKit.configureStroke(paint, outlineColor, sw)
            canvas.drawRoundRect(l + half, t + half, r - half, b - half, rad, rad, paint)
            paint.setStyle(Paint.Style.FILL)

    sync fn drawSwitch(canvas: Canvas, paint: Paint, l: f32, t: f32, w: f32, h: f32, progress: f32, scheme: MD3ColorScheme):
        let p = Easings.smoothStep(progress)
        let r = l + w
        let b = t + h
        let trackRad = h * 0.5
        let trackColor = ColorUtils.lerp(scheme.surfaceContainerHighest, scheme.primary, p)
        PaintKit.configureFill(paint, trackColor)
        canvas.drawRoundRect(l, t, r, b, trackRad, trackRad, paint)
        if p < 0.99:
            let outlineAlpha = Math.round((1.0 - p) * 255.0)
            let sw = Units.dpf(2.0)
            let half = sw * 0.5
            PaintKit.configureStroke(paint, ColorUtils.withAlpha(scheme.outline, outlineAlpha), sw)
            canvas.drawRoundRect(l + half, t + half, r - half, b - half, trackRad, trackRad, paint)
        let minThumbR = h * 0.28
        let maxThumbR = h * 0.38
        let thumbR = Easings.lerp(minThumbR, maxThumbR, p)
        let pad = h * 0.5
        let cx = Easings.lerp(l + pad, r - pad, p)
        let cy = t + pad
        let thumbColor = ColorUtils.lerp(scheme.outline, scheme.onPrimary, p)
        PaintKit.configureFill(paint, thumbColor)
        canvas.drawCircle(cx, cy, thumbR, paint)

    sync fn drawLinearProgress(canvas: Canvas, paint: Paint, l: f32, t: f32, r: f32, b: f32, progress: f32, activeColor: i32, trackColor: i32, gapPx: f32 = 8.0):
        let p = Easings.clamp01(progress)
        let h = b - t
        let rad = h * 0.5
        let totalW = r - l
        let activeW = totalW * p
        if p < 0.999:
            let trackLeft = activeW > 0.0 ? (l + activeW + gapPx) : l
            if trackLeft < r:
                PaintKit.configureFill(paint, trackColor)
                canvas.drawRoundRect(trackLeft, t, r, b, rad, rad, paint)
        if activeW > 0.5:
            let activeRight = l + activeW
            PaintKit.configureFill(paint, activeColor)
            canvas.drawRoundRect(l, t, activeRight, b, rad, rad, paint)

    sync fn drawBadgeDot(canvas: Canvas, paint: Paint, cx: f32, cy: f32, radius: f32, badgeColor: i32, cutoutColor: i32 = 0, cutoutWidthPx: f32 = 0.0):
        if cutoutColor != 0 and cutoutWidthPx > 0.0:
            PaintKit.configureFill(paint, cutoutColor)
            canvas.drawCircle(cx, cy, radius + cutoutWidthPx, paint)
        PaintKit.configureFill(paint, badgeColor)
        canvas.drawCircle(cx, cy, radius, paint)

    sync fn drawDivider(canvas: Canvas, paint: Paint, startX: f32, endX: f32, y: f32, color: i32, thicknessPx: f32 = 1.0):
        let half = thicknessPx * 0.5
        PaintKit.configureFill(paint, color)
        canvas.drawRect(startX, y - half, endX, y + half, paint)

    sync fn drawStateRipple(canvas: Canvas, paint: Paint, cx: f32, cy: f32, maxRadius: f32, progress: f32, contentColor: i32):
        let p = Easings.emphasizedDecelerate(progress)
        if p <= 0.0 or p >= 1.0:
            return
        let fade = 1.0 - Easings.accelerateCubic(progress)
        let alpha = Math.round((MD3Tokens.STATE_PRESS_ALPHA as f32) * fade)
        let curR = maxRadius * p
        PaintKit.configureFill(paint, ColorUtils.withAlpha(contentColor, alpha))
        canvas.drawCircle(cx, cy, curR, paint)

    sync fn drawFabSurface(canvas: Canvas, paint: Paint, l: f32, t: f32, sizePx: f32, scheme: MD3ColorScheme, isPrimary: bool = true):
        let rad = Units.dpf(MD3Tokens.CORNER_LARGE_DP)
        let container = isPrimary ? scheme.primaryContainer : scheme.secondaryContainer
        let border = ColorUtils.adaptiveStrokeFor(container, 36)
        MD3Components.drawSurfaceCard(canvas, paint, l, t, l + sizePx, t + sizePx, rad, container, border, Units.dpf(0.75))

    sync fn drawBottomSheetHandle(canvas: Canvas, paint: Paint, centerX: f32, topY: f32, scheme: MD3ColorScheme):
        let w = Units.dpf(32.0)
        let h = Units.dpf(4.0)
        let rad = h * 0.5
        let l = centerX - w * 0.5
        let handleColor = ColorUtils.withAlpha(scheme.onSurfaceVariant, 102)
        PaintKit.configureFill(paint, handleColor)
        canvas.drawRoundRect(l, topY, l + w, topY + h, rad, rad, paint)
"#;

const COL_TYPES: &[&str] = &[
    "IntList",
    "FloatList",
    "IntIntMap",
    "IntObjMap",
    "LruCache",
    "RingBuffer",
    "List",
    "Map",
];

const REFLECT_TYPES: &[&str] = &["Reflect"];

const BENCH_TYPES: &[&str] = &["Bench"];

const GFX_TYPES: &[&str] = &[
    "ColorVal",
    "ColorUtils",
    "MD3ColorScheme",
    "MD3Tokens",
    "Easings",
    "Units",
    "PaintKit",
    "ShaderKit",
    "PathKit",
    "MD3Components",
];

pub const STD_SYS_SRC: &str = r#"
package std.sys

import java.lang.System
import java.lang.Runtime
import synvra.hook.SynvraBridge

object Sys:
    sync fn nowMs() -> i64:
        return System.currentTimeMillis()

    sync fn nanoTime() -> i64:
        return System.nanoTime()

    sync fn env(name: String) -> String:
        val v = System.getenv(name)
        return v ?? ""

    sync fn prop(name: String) -> String:
        val v = System.getProperty(name)
        return v ?? ""

    sync fn cpus() -> i32:
        return Runtime.getRuntime().availableProcessors()

    sync fn gc():
        System.gc()

    sync fn unsealHiddenApi() -> bool:
        return SynvraBridge.unsealHiddenApi()

    sync fn loadNative(name: String) -> bool:
        try:
            System.loadLibrary(name)
            return true
        catch e:
            return false

    sync fn loadNativePath(path: String) -> bool:
        try:
            System.load(path)
            return true
        catch e:
            return false
"#;

const SYS_TYPES: &[&str] = &["Sys"];

pub const STD_IO_SRC: &str = r#"
package std.io

import java.io.File
import java.io.FileOutputStream
import java.io.FileInputStream
import java.lang.String

object Fs:
    sync fn exists(path: String) -> bool:
        val f = File(path)
        return f.exists()

    sync fn mkdirs(path: String) -> bool:
        val f = File(path)
        return f.mkdirs()

    sync fn delete(path: String) -> bool:
        val f = File(path)
        return f.delete()

    sync fn writeText(path: String, text: String) -> bool:
        try:
            val fos = FileOutputStream(path)
            defer fos.close()
            val bytes = text.getBytes()
            fos.write(bytes)
            fos.flush()
            return true
        catch e:
            return false

    sync fn readText(path: String) -> String:
        try:
            val f = File(path)
            if not f.exists():
                return ""
            val len = f.length() as i32
            if len <= 0:
                return ""
            val buf = newByteArray(len)
            val fis = FileInputStream(f)
            defer fis.close()
            val n = fis.read(buf)
            if n <= 0:
                return ""
            return String(buf, 0, n)
        catch e:
            return ""
"#;

const IO_TYPES: &[&str] = &["Fs"];

pub const STD_JSON_SRC: &str = r#"
package std.json

import java.lang.StringBuilder

object Json:
    sync fn escape(input: String) -> String:
        if input == null:
            return ""
        val sb = StringBuilder()
        val n = input.length()
        for i in 0..n:
            val ch = input.charAt(i) as i32
            if ch == 34:
                sb.append("\\\"")
            elif ch == 92:
                sb.append("\\\\")
            elif ch == 10:
                sb.append("\\n")
            elif ch == 13:
                sb.append("\\r")
            elif ch == 9:
                sb.append("\\t")
            else:
                sb.append(input.substring(i, i + 1))
        return sb.toString()

    sync fn kvStr(key: String, value: String) -> String:
        val ek = Json.escape(key)
        val ev = Json.escape(value)
        return f"\"{ek}\":\"{ev}\""

    sync fn kvInt(key: String, value: i64) -> String:
        val ek = Json.escape(key)
        return f"\"{ek}\":{value}"

    sync fn kvBool(key: String, value: bool) -> String:
        val ek = Json.escape(key)
        val b = if value: "true" else: "false"
        return f"\"{ek}\":{b}"
"#;

const JSON_TYPES: &[&str] = &["Json"];

pub const STD_NET_SRC: &str = r#"
package std.net

import java.net.URL
import java.io.BufferedReader
import java.io.InputStreamReader
import java.lang.StringBuilder

object Http:
    sync fn get(urlStr: String, timeoutMs: i32 = 8000) -> String:
        try:
            val url = URL(urlStr)
            val conn = url.openConnection()
            conn.setConnectTimeout(timeoutMs)
            conn.setReadTimeout(timeoutMs)
            val stream = conn.getInputStream()
            defer stream.close()
            val reader = BufferedReader(InputStreamReader(stream))
            defer reader.close()
            val sb = StringBuilder()
            mut line = reader.readLine()
            while line != null:
                sb.append(line)
                sb.append("\n")
                line = reader.readLine()
            return sb.toString()
        catch e:
            return ""
"#;

const NET_TYPES: &[&str] = &["Http"];

pub const STD_ANDROID_SRC: &str = r#"
package std.android

object AndroidUi:
    inline sync fn dpToPx(dp: f32, density: f32) -> i32:
        return (dp * density + 0.5f) as i32

    inline sync fn clampAlpha(a: i32) -> i32:
        if a < 0:
            return 0
        if a > 255:
            return 255
        return a

    inline sync fn isDarkColor(argb: i32) -> bool:
        val r = (argb >>> 16) & 255
        val g = (argb >>> 8) & 255
        val b = argb & 255
        val luma = r * 299 + g * 587 + b * 114
        return luma < 128000
"#;

const ANDROID_TYPES: &[&str] = &["AndroidUi"];

fn parse_std_module(name: &str, src: &str) -> Result<Module, String> {
    let tokens = Lexer::new(src)
        .tokenize()
        .map_err(|e| format!("stdlib {} lex error: {}", name, e))?;
    let mut m = SynvraParser::new(tokens)
        .parse_module(name)
        .map_err(|e| format!("stdlib {} parse error: {}", name, e))?;
    m.is_library = true;
    Ok(m)
}

/// Automatically injects built-in `std.*` modules (`std.col`, `std.reflect`, `std.bench`,
/// `std.gfx`, `std.sys`, `std.io`, `std.json`, `std.net`, `std.android`) when imported.
/// Tree-shaking in `dce.rs` strips unused classes/methods.
pub fn inject_std_modules(modules: &mut Vec<Module>) -> Result<(), String> {
    let mut existing: HashSet<String> = modules
        .iter()
        .filter_map(|m| m.package.clone().or_else(|| Some(m.name.clone())))
        .collect();

    let mut need_col = false;
    let mut need_reflect = false;
    let mut need_bench = false;
    let mut need_gfx = false;
    let mut need_sys = false;
    let mut need_io = false;
    let mut need_json = false;
    let mut need_net = false;
    let mut need_android = false;

    for m in modules.iter() {
        for imp in &m.imports {
            let p = imp.path.trim_start_matches('.');
            let bind = imp.binding();
            if p == "std.col"
                || p.starts_with("std.col.")
                || (p == "std" && bind == "col")
                || COL_TYPES.contains(&bind)
            {
                need_col = true;
            }
            if p == "std.reflect"
                || p.starts_with("std.reflect.")
                || (p == "std" && bind == "reflect")
                || REFLECT_TYPES.contains(&bind)
            {
                need_reflect = true;
            }
            if p == "std.bench"
                || p.starts_with("std.bench.")
                || (p == "std" && bind == "bench")
                || BENCH_TYPES.contains(&bind)
            {
                need_bench = true;
            }
            if p == "std.gfx"
                || p.starts_with("std.gfx.")
                || (p == "std" && bind == "gfx")
                || GFX_TYPES.contains(&bind)
            {
                need_gfx = true;
            }
            if p == "std.sys"
                || p.starts_with("std.sys.")
                || (p == "std" && bind == "sys")
                || SYS_TYPES.contains(&bind)
            {
                need_sys = true;
            }
            if p == "std.io"
                || p.starts_with("std.io.")
                || (p == "std" && bind == "io")
                || IO_TYPES.contains(&bind)
            {
                need_io = true;
            }
            if p == "std.json"
                || p.starts_with("std.json.")
                || (p == "std" && bind == "json")
                || JSON_TYPES.contains(&bind)
            {
                need_json = true;
            }
            if p == "std.net"
                || p.starts_with("std.net.")
                || (p == "std" && bind == "net")
                || NET_TYPES.contains(&bind)
            {
                need_net = true;
            }
            if p == "std.android"
                || p.starts_with("std.android.")
                || (p == "std" && bind == "android")
                || ANDROID_TYPES.contains(&bind)
            {
                need_android = true;
            }
        }
    }

    if need_col && !existing.contains("std.col") {
        existing.insert("std.col".to_string());
        modules.push(parse_std_module("std_col", STD_COL_SRC)?);
    }
    if need_reflect && !existing.contains("std.reflect") {
        existing.insert("std.reflect".to_string());
        modules.push(parse_std_module("std_reflect", STD_REFLECT_SRC)?);
    }
    if need_bench && !existing.contains("std.bench") {
        existing.insert("std.bench".to_string());
        modules.push(parse_std_module("std_bench", STD_BENCH_SRC)?);
    }
    if need_gfx && !existing.contains("std.gfx") {
        existing.insert("std.gfx".to_string());
        modules.push(parse_std_module("std_gfx", STD_GFX_SRC)?);
    }
    if need_sys && !existing.contains("std.sys") {
        existing.insert("std.sys".to_string());
        modules.push(parse_std_module("std_sys", STD_SYS_SRC)?);
    }
    if need_io && !existing.contains("std.io") {
        existing.insert("std.io".to_string());
        modules.push(parse_std_module("std_io", STD_IO_SRC)?);
    }
    if need_json && !existing.contains("std.json") {
        existing.insert("std.json".to_string());
        modules.push(parse_std_module("std_json", STD_JSON_SRC)?);
    }
    if need_net && !existing.contains("std.net") {
        existing.insert("std.net".to_string());
        modules.push(parse_std_module("std_net", STD_NET_SRC)?);
    }
    if need_android && !existing.contains("std.android") {
        existing.insert("std.android".to_string());
        modules.push(parse_std_module("std_android", STD_ANDROID_SRC)?);
    }

    Ok(())
}
