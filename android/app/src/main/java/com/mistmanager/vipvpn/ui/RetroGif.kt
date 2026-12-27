package com.mistmanager.vipvpn.ui

import android.content.Context
import android.graphics.Bitmap
import android.os.SystemClock
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.IntSize
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import java.io.ByteArrayOutputStream
import java.util.concurrent.ConcurrentHashMap

data class DecodedGifFrame(
    val bitmap: ImageBitmap,
    val endMs: Long,
)

data class DecodedGif(
    val width: Int,
    val height: Int,
    val frames: List<DecodedGifFrame>,
    val totalDurationMs: Long,
) {
    fun frameAt(elapsedMs: Long): ImageBitmap {
        if (frames.size == 1 || totalDurationMs <= 0L) return frames[0].bitmap
        val t = ((elapsedMs % totalDurationMs) + totalDurationMs) % totalDurationMs
        // Binary search first frame with endMs > t
        var lo = 0
        var hi = frames.lastIndex
        while (lo < hi) {
            val mid = (lo + hi) ushr 1
            if (frames[mid].endMs <= t) lo = mid + 1 else hi = mid
        }
        return frames[lo].bitmap
    }
}

/**
 * Pure-Kotlin disposal-aware GIF87a/89a decoder with LZW, transparency, disposal 0/1/2/3,
 * global & local color tables, and interlace support. Zero external dependencies, works API 24–36.
 * Frame delays are clamped to a minimum of 30ms matching src/ui/forum.rs.
 */
object RetroGifCache {
    private val cache = ConcurrentHashMap<String, DecodedGif>()

    fun getOrLoad(context: Context, assetName: String): DecodedGif? {
        cache[assetName]?.let { return it }
        return try {
            val bytes = context.assets.open("forum/$assetName").use { it.readBytes() }
            val decoded = decode(bytes)
            if (decoded != null) {
                cache[assetName] = decoded
            }
            decoded
        } catch (_: Throwable) {
            null
        }
    }

    fun decode(data: ByteArray): DecodedGif? {
        if (data.size < 14) return null
        val header = String(data, 0, 6, Charsets.US_ASCII)
        if (header != "GIF87a" && header != "GIF89a") return null

        var pos = 6
        fun u8(): Int = if (pos < data.size) data[pos++].toInt() and 0xFF else 0
        fun u16(): Int {
            val lo = u8()
            val hi = u8()
            return lo or (hi shl 8)
        }
        fun readColorTable(count: Int): IntArray {
            val table = IntArray(count)
            for (i in 0 until count) {
                val r = u8()
                val g = u8()
                val b = u8()
                table[i] = (0xFF shl 24) or (r shl 16) or (g shl 8) or b
            }
            return table
        }
        fun skipSubBlocks() {
            while (pos < data.size) {
                val len = u8()
                if (len == 0) break
                pos = (pos + len).coerceAtMost(data.size)
            }
        }
        fun readSubBlocks(): ByteArray {
            val out = ByteArrayOutputStream()
            while (pos < data.size) {
                val len = u8()
                if (len == 0) break
                val actual = len.coerceAtMost(data.size - pos)
                out.write(data, pos, actual)
                pos += actual
            }
            return out.toByteArray()
        }

        val screenW = u16()
        val screenH = u16()
        if (screenW <= 0 || screenH <= 0 || screenW > 2048 || screenH > 2048) return null

        val lsdPacked = u8()
        val hasGct = (lsdPacked and 0x80) != 0
        val gctSize = 1 shl ((lsdPacked and 0x07) + 1)
        @Suppress("UNUSED_VARIABLE")
        val bgIndex = u8()
        @Suppress("UNUSED_VARIABLE")
        val aspectRatio = u8()

        val gct = if (hasGct) readColorTable(gctSize) else IntArray(0)

        val canvas = IntArray(screenW * screenH) // initialized transparent (0)
        var prevCanvas: IntArray? = null
        val frames = ArrayList<DecodedGifFrame>()
        var elapsed = 0L

        var disposal = 0
        var hasTransparency = false
        var transparentIndex = -1
        var delayMs = 100L

        while (pos < data.size) {
            when (val block = u8()) {
                0x21 -> { // Extension
                    val label = u8()
                    if (label == 0xF9) { // Graphic Control Extension
                        val size = u8()
                        if (size >= 4) {
                            val packed = u8()
                            disposal = (packed ushr 2) and 0x07
                            hasTransparency = (packed and 0x01) != 0
                            val delayCs = u16()
                            delayMs = maxOf(delayCs * 10L, 30L)
                            transparentIndex = u8()
                            if (size > 4) {
                                pos = (pos + (size - 4)).coerceAtMost(data.size)
                            }
                        } else {
                            pos = (pos + size).coerceAtMost(data.size)
                        }
                        skipSubBlocks()
                    } else {
                        skipSubBlocks()
                    }
                }
                0x2C -> { // Image Descriptor
                    val left = u16()
                    val top = u16()
                    val imgW = u16()
                    val imgH = u16()
                    val imgPacked = u8()
                    val hasLct = (imgPacked and 0x80) != 0
                    val interlace = (imgPacked and 0x40) != 0
                    val lctSize = 1 shl ((imgPacked and 0x07) + 1)
                    val colorTable = if (hasLct) readColorTable(lctSize) else gct

                    val minCodeSize = u8()
                    val lzwBytes = readSubBlocks()
                    if (imgW > 0 && imgH > 0 && colorTable.isNotEmpty() && minCodeSize in 2..11) {
                        val indices = decodeLzw(lzwBytes, minCodeSize, imgW * imgH)
                        if (disposal == 3) {
                            prevCanvas = canvas.copyOf()
                        }

                        val mappedRow: (Int) -> Int = if (interlace) {
                            val order = IntArray(imgH)
                            var r = 0
                            val starts = intArrayOf(0, 4, 2, 1)
                            val steps = intArrayOf(8, 8, 4, 2)
                            for (pass in 0 until 4) {
                                var y = starts[pass]
                                while (y < imgH) {
                                    order[r++] = y
                                    y += steps[pass]
                                }
                            }
                            { row -> order[row] }
                        } else {
                            { row -> row }
                        }

                        for (srcY in 0 until imgH) {
                            val dstY = top + mappedRow(srcY)
                            if (dstY !in 0 until screenH) continue
                            val srcRowOff = srcY * imgW
                            val dstRowOff = dstY * screenW
                            for (srcX in 0 until imgW) {
                                val dstX = left + srcX
                                if (dstX !in 0 until screenW) continue
                                val colorIdx = indices[srcRowOff + srcX]
                                if (hasTransparency && colorIdx == transparentIndex) continue
                                if (colorIdx in colorTable.indices) {
                                    canvas[dstRowOff + dstX] = colorTable[colorIdx]
                                }
                            }
                        }

                        elapsed += maxOf(delayMs, 30L)
                        val bitmap = Bitmap.createBitmap(
                            canvas,
                            screenW,
                            screenH,
                            Bitmap.Config.ARGB_8888,
                        ).asImageBitmap()
                        frames.add(DecodedGifFrame(bitmap = bitmap, endMs = elapsed))

                        // Disposal for next frame
                        when (disposal) {
                            2 -> { // Restore to background (transparent)
                                val y0 = top.coerceIn(0, screenH)
                                val y1 = (top + imgH).coerceIn(0, screenH)
                                val x0 = left.coerceIn(0, screenW)
                                val x1 = (left + imgW).coerceIn(0, screenW)
                                for (y in y0 until y1) {
                                    val rowOff = y * screenW
                                    for (x in x0 until x1) {
                                        canvas[rowOff + x] = 0
                                    }
                                }
                            }
                            3 -> { // Restore to previous
                                if (prevCanvas != null) {
                                    System.arraycopy(prevCanvas, 0, canvas, 0, canvas.size)
                                    prevCanvas = null
                                }
                            }
                        }
                    }
                    // Reset GCE for next frame
                    disposal = 0
                    hasTransparency = false
                    transparentIndex = -1
                    delayMs = 100L
                }
                0x3B -> break // Trailer
                else -> break
            }
        }

        if (frames.isEmpty()) return null
        return DecodedGif(
            width = screenW,
            height = screenH,
            frames = frames,
            totalDurationMs = elapsed,
        )
    }

    private fun decodeLzw(input: ByteArray, minCodeSize: Int, pixelCount: Int): IntArray {
        val output = IntArray(pixelCount)
        val clearCode = 1 shl minCodeSize
        val endCode = clearCode + 1
        var codeSize = minCodeSize + 1
        var codeMask = (1 shl codeSize) - 1
        var nextCode = endCode + 1

        val maxStack = 4096
        val prefix = IntArray(maxStack)
        val suffix = IntArray(maxStack)
        val pixelStack = IntArray(maxStack + 1)

        var bitPos = 0
        val totalBits = input.size * 8

        fun readCode(): Int {
            if (bitPos >= totalBits) return endCode
            var result = 0
            var shift = 0
            var remaining = codeSize
            while (remaining > 0 && bitPos < totalBits) {
                val byteIdx = bitPos ushr 3
                val bitOff = bitPos and 7
                val bitsAvail = minOf(8 - bitOff, remaining)
                val mask = (1 shl bitsAvail) - 1
                result = result or (((input[byteIdx].toInt() and 0xFF) ushr bitOff) and mask shl shift)
                bitPos += bitsAvail
                shift += bitsAvail
                remaining -= bitsAvail
            }
            return result
        }

        var oldCode = -1
        var firstChar = 0
        var outIdx = 0

        while (outIdx < pixelCount) {
            val code = readCode()
            if (code == endCode) break
            if (code == clearCode) {
                codeSize = minCodeSize + 1
                codeMask = (1 shl codeSize) - 1
                nextCode = endCode + 1
                oldCode = -1
                continue
            }
            if (oldCode == -1) {
                if (code < clearCode) {
                    output[outIdx++] = code
                    oldCode = code
                    firstChar = code
                }
                continue
            }

            var inCode = code
            var stackTop = 0
            if (code >= nextCode) {
                if (stackTop < maxStack) pixelStack[stackTop++] = firstChar
                inCode = oldCode
            }
            while (inCode >= clearCode && stackTop < maxStack) {
                pixelStack[stackTop++] = suffix[inCode]
                inCode = prefix[inCode]
            }
            firstChar = inCode
            if (stackTop < maxStack) pixelStack[stackTop++] = firstChar

            while (stackTop > 0 && outIdx < pixelCount) {
                output[outIdx++] = pixelStack[--stackTop]
            }

            if (nextCode < maxStack) {
                prefix[nextCode] = oldCode
                suffix[nextCode] = firstChar
                nextCode++
                if (nextCode > codeMask && codeSize < 12) {
                    codeSize++
                    codeMask = (1 shl codeSize) - 1
                }
            }
            oldCode = code
        }

        return output
    }
}

/**
 * Shared frame clock for GIF animations. Returns a lambda that MUST only be read
 * inside the Canvas draw phase to avoid full-screen recomposition.
 * Caps redraws at 20 FPS (50 ms tick) and pauses when [paused] is true or
 * lifecycle drops below STARTED.
 */
@Composable
fun rememberGifClockMs(paused: Boolean = false): () -> Long {
    val elapsedMs = remember { mutableLongStateOf(0L) }
    val lifecycleOwner = LocalLifecycleOwner.current
    LaunchedEffect(lifecycleOwner, paused) {
        if (paused) return@LaunchedEffect
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            val baseMs = elapsedMs.longValue
            val startMs = SystemClock.uptimeMillis()
            while (true) {
                delay(50L)
                elapsedMs.longValue = baseMs + (SystemClock.uptimeMillis() - startMs)
            }
        }
    }
    return remember(elapsedMs) { { elapsedMs.longValue } }
}

/**
 * Renders an animated forum GIF from assets/forum/<assetName> using strict nearest-neighbor filtering.
 */
@Composable
fun RetroGifImage(
    assetName: String,
    modifier: Modifier = Modifier,
    timeMs: (() -> Long)? = null,
) {
    val context = LocalContext.current
    val gif = remember(assetName) { RetroGifCache.getOrLoad(context, assetName) } ?: return
    val ownedTime = if (timeMs == null && gif.frames.size > 1) rememberGifClockMs() else null
    val clock = timeMs ?: ownedTime

    Canvas(modifier = modifier) {
        val t = clock?.invoke() ?: 0L
        val frame = gif.frameAt(t)
        drawImage(
            image = frame,
            dstSize = IntSize(
                size.width.toInt().coerceAtLeast(1),
                size.height.toInt().coerceAtLeast(1),
            ),
            filterQuality = FilterQuality.None,
        )
    }
}
