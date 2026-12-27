package com.mistmanager.vipvpn.ui

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.BasicText
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLifecycleOwner
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

@Composable
fun QrScannerDialog(
    actions: UiActions,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current

    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    var statusMessage by remember { mutableStateOf("Наведите камеру на QR-код сервера.") }
    val handled = remember { AtomicBoolean(false) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission(),
    ) { granted ->
        hasCameraPermission = granted
        if (!granted) {
            statusMessage = "Доступ к камере не выдан. Вы можете выбрать фото QR-кода из галереи."
        }
    }

    LaunchedEffect(Unit) {
        if (!hasCameraPermission) {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    RetroWindowDialog(
        title = "Сканер QR-кода",
        icon = RetroArt.SEARCH,
        onDismiss = onDismiss,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .aspectRatio(1f)
                .background(QipColors.Black)
                .retroSunken()
                .padding(2.dp),
            contentAlignment = Alignment.Center,
        ) {
            if (hasCameraPermission) {
                val executor = remember { Executors.newSingleThreadExecutor() }
                val reader = remember {
                    MultiFormatReader().apply {
                        setHints(
                            mapOf(
                                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                                DecodeHintType.TRY_HARDER to true,
                            ),
                        )
                    }
                }
                val mainExecutor = remember { ContextCompat.getMainExecutor(context) }

                DisposableEffect(Unit) {
                    onDispose {
                        executor.shutdown()
                    }
                }

                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = { ctx ->
                        val previewView = PreviewView(ctx)
                        val providerFuture = ProcessCameraProvider.getInstance(ctx)
                        providerFuture.addListener({
                            try {
                                val provider = providerFuture.get()
                                val preview = Preview.Builder().build().also {
                                    it.setSurfaceProvider(previewView.surfaceProvider)
                                }
                                val analysis = ImageAnalysis.Builder()
                                    .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                                    .build()
                                    .also { imageAnalysis ->
                                        imageAnalysis.setAnalyzer(executor) { proxy ->
                                            if (handled.get()) {
                                                proxy.close()
                                                return@setAnalyzer
                                            }
                                            val decoded = decodeQrFrame(proxy, reader)
                                            proxy.close()
                                            if (!decoded.isNullOrBlank() && handled.compareAndSet(false, true)) {
                                                mainExecutor.execute {
                                                    val trimmed = decoded.trim()
                                                    val err = actions.onAddProfileFromKey(trimmed, "")
                                                    if (err == null) {
                                                        onDismiss()
                                                    } else {
                                                        actions.onOpenDialog(
                                                            ActiveDialog.AddProfile(
                                                                initialTab = if (trimmed.startsWith("https://")) {
                                                                    AddTab.Subscription
                                                                } else {
                                                                    AddTab.Paste
                                                                },
                                                                prefillText = trimmed,
                                                            ),
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                provider.unbindAll()
                                provider.bindToLifecycle(
                                    lifecycleOwner,
                                    CameraSelector.DEFAULT_BACK_CAMERA,
                                    preview,
                                    analysis,
                                )
                            } catch (t: Throwable) {
                                mainExecutor.execute {
                                    statusMessage = "Не удалось открыть камеру: ${t.localizedMessage ?: "ошибка"}"
                                }
                            }
                        }, mainExecutor)
                        previewView
                    },
                )

                // Crisp retro viewfinder square overlay
                Box(
                    modifier = Modifier
                        .fillMaxWidth(0.68f)
                        .aspectRatio(1f)
                        .border(2.dp, QipColors.White, RectangleShape),
                )
            } else {
                Column(
                    modifier = Modifier.padding(16.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    RetroSprite(RetroArt.PC, 32.dp, contentDescription = null)
                    Spacer(Modifier.height(10.dp))
                    BasicText(
                        text = "Нужен доступ к камере,\nчтобы считать QR-код",
                        style = qipTextStyle(
                            size = 13.sp,
                            color = QipColors.White,
                            textAlign = TextAlign.Center,
                        ),
                    )
                    Spacer(Modifier.height(10.dp))
                    RetroButton(
                        text = "Разрешить камеру",
                        icon = RetroArt.ON,
                        onClick = { permissionLauncher.launch(Manifest.permission.CAMERA) },
                    )
                }
            }
        }

        Spacer(Modifier.height(8.dp))

        BasicText(
            text = statusMessage,
            style = qipTextStyle(
                size = 12.sp,
                weight = if (!hasCameraPermission) FontWeight.Bold else FontWeight.Normal,
                color = if (!hasCameraPermission) QipColors.Red else QipColors.Sub,
            ),
        )

        RetroHorizontalDivider(modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.End),
        ) {
            RetroButton(
                text = "Из галереи",
                icon = RetroArt.FOLDER,
                onClick = {
                    onDismiss()
                    actions.onOpenQrImageImport()
                },
                modifier = Modifier.weight(1f),
            )
            RetroButton(
                text = "Отмена",
                isDefault = true,
                onClick = onDismiss,
                modifier = Modifier.width(100.dp),
            )
        }
    }
}

private fun decodeQrFrame(proxy: ImageProxy, reader: MultiFormatReader): String? {
    val plane = proxy.planes.firstOrNull() ?: return null
    val buffer = plane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    val width = proxy.width
    val height = proxy.height
    if (width <= 0 || height <= 0) return null

    // Handle rowStride padding cleanly for devices where rowStride != width
    val rowStride = plane.rowStride
    val yData = if (rowStride == width && data.size >= width * height) {
        data
    } else {
        val compact = ByteArray(width * height)
        for (row in 0 until height) {
            val srcPos = row * rowStride
            val copyLen = minOf(width, data.size - srcPos)
            if (copyLen > 0) {
                System.arraycopy(data, srcPos, compact, row * width, copyLen)
            }
        }
        compact
    }

    return try {
        val source = PlanarYUVLuminanceSource(
            yData,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        reader.decodeWithState(bitmap).text
    } catch (_: Throwable) {
        null
    } finally {
        reader.reset()
    }
}
