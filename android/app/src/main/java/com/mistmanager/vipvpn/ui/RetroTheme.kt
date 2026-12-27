package com.mistmanager.vipvpn.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxScope
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.RectangleShape
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties

/**
 * Exact QIP/ICQ Win98 retro palette from src/ui/draw.rs & views.rs.
 */
object QipColors {
    val Face = Color(0xFFD4D0C8)
    val BevelLight = Color(0xFFE8E5E0)
    val White = Color(0xFFFFFFFF)
    val Mid = Color(0xFF808080)
    val Edge = Color(0xFF404040)
    val Ink = Color(0xFF101010)
    val Black = Color(0xFF000000)

    val Blue = Color(0xFF0B377F)
    val Link = Color(0xFF083FA1)
    val Good = Color(0xFF107119)
    val Red = Color(0xFFB22216)
    val Sub = Color(0xFF474F60)

    val TitleStart = Color(0xFF09256C)
    val TitleEnd = Color(0xFF98B9DF)

    val PanelTop = Color(0xFFE5F2FF)
    val PanelBottom = Color(0xFFFFFFFF)
    val PanelHeaderStart = Color(0xFFD9E4F3)
    val PanelHeaderEnd = Color(0xFFF4F8FC)
    val PanelHeaderRule = Color(0xFF96A8BD)

    val SelectedStart = Color(0xFF0C367B)
    val SelectedEnd = Color(0xFF346AB6)
    val SelectedSub = Color(0xFFE0F3FF)

    val AboutGradStart = Color(0xFFCDE6FF)
    val TrafficBg = Color(0xFF001D22)
    val TrafficGrid = Color(0xFF114443)
}

/**
 * Classic crisp sans-serif text style (Tahoma-like metrics, no Material 3 overrides).
 */
fun qipTextStyle(
    size: TextUnit = 13.sp,
    weight: FontWeight = FontWeight.Normal,
    color: Color = QipColors.Ink,
    fontFamily: FontFamily = FontFamily.SansSerif,
    textAlign: TextAlign = TextAlign.Start,
): TextStyle = TextStyle(
    fontFamily = fontFamily,
    fontSize = size,
    fontWeight = weight,
    color = color,
    textAlign = textAlign,
    lineHeight = size * 1.25f,
)

@Composable
fun RetroTheme(content: @Composable () -> Unit) {
    // Pure custom QIP/ICQ theme with sharp corners, zero Material 3 pills or dynamic color.
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(QipColors.Face),
    ) {
        content()
    }
}

/**
 * Classic Win98 3D raised bevel: white/light top-left, dark/mid bottom-right.
 */
fun Modifier.retroRaised(
    outerBorder: Boolean = true,
    strokeDp: Dp = 1.dp,
): Modifier = drawBehind {
    val s = strokeDp.toPx()
    val w = this.size.width
    val h = this.size.height
    if (w <= s * 4 || h <= s * 4) return@drawBehind
    // Outer frame
    if (outerBorder) {
        drawRect(QipColors.White, Offset(0f, 0f), Size(w - s, s))
        drawRect(QipColors.White, Offset(0f, s), Size(s, h - 2 * s))
        drawRect(QipColors.Edge, Offset(w - s, 0f), Size(s, h))
        drawRect(QipColors.Edge, Offset(0f, h - s), Size(w, s))
        // Inner frame
        drawRect(QipColors.BevelLight, Offset(s, s), Size(w - 3 * s, s))
        drawRect(QipColors.BevelLight, Offset(s, 2 * s), Size(s, h - 4 * s))
        drawRect(QipColors.Mid, Offset(w - 2 * s, s), Size(s, h - 2 * s))
        drawRect(QipColors.Mid, Offset(s, h - 2 * s), Size(w - 2 * s, s))
    } else {
        drawRect(QipColors.White, Offset(0f, 0f), Size(w - s, s))
        drawRect(QipColors.White, Offset(0f, s), Size(s, h - 2 * s))
        drawRect(QipColors.Mid, Offset(w - s, 0f), Size(s, h))
        drawRect(QipColors.Mid, Offset(0f, h - s), Size(w, s))
    }
}

/**
 * Classic Win98 3D sunken bevel: mid/edge top-left, white/light bottom-right.
 */
fun Modifier.retroSunken(
    strokeDp: Dp = 1.dp,
    singleLine: Boolean = false,
): Modifier = drawBehind {
    val s = strokeDp.toPx()
    val w = this.size.width
    val h = this.size.height
    if (w <= s * 2 || h <= s * 2) return@drawBehind
    if (singleLine) {
        drawRect(QipColors.Mid, Offset(0f, 0f), Size(w - s, s))
        drawRect(QipColors.Mid, Offset(0f, s), Size(s, h - 2 * s))
        drawRect(QipColors.White, Offset(w - s, 0f), Size(s, h))
        drawRect(QipColors.White, Offset(0f, h - s), Size(w, s))
    } else {
        drawRect(QipColors.Mid, Offset(0f, 0f), Size(w - s, s))
        drawRect(QipColors.Mid, Offset(0f, s), Size(s, h - 2 * s))
        drawRect(QipColors.White, Offset(w - s, 0f), Size(s, h))
        drawRect(QipColors.White, Offset(0f, h - s), Size(w, s))
        // Inner dark edge
        drawRect(QipColors.Edge, Offset(s, s), Size(w - 3 * s, s))
        drawRect(QipColors.Edge, Offset(s, 2 * s), Size(s, h - 4 * s))
        drawRect(QipColors.BevelLight, Offset(w - 2 * s, s), Size(s, h - 2 * s))
        drawRect(QipColors.BevelLight, Offset(s, h - 2 * s), Size(w - 2 * s, s))
    }
}

/**
 * Sunken panel with classic QIP blue->white vertical gradient.
 */
fun Modifier.retroPanel(): Modifier = this
    .background(
        Brush.verticalGradient(listOf(QipColors.PanelTop, QipColors.PanelBottom)),
    )
    .retroSunken()

/**
 * Horizontal or vertical 2px etched divider (MID line + WHITE highlight).
 */
@Composable
fun RetroHorizontalDivider(modifier: Modifier = Modifier) {
    Column(modifier = modifier.fillMaxWidth()) {
        Box(Modifier.fillMaxWidth().height(1.dp).background(QipColors.Mid))
        Box(Modifier.fillMaxWidth().height(1.dp).background(QipColors.White))
    }
}

@Composable
fun RetroVerticalDivider(
    height: Dp = 24.dp,
    modifier: Modifier = Modifier,
) {
    Row(modifier = modifier.height(height)) {
        Box(Modifier.width(1.dp).height(height).background(QipColors.Mid))
        Box(Modifier.width(1.dp).height(height).background(QipColors.White))
    }
}

/**
 * Classic QIP/Win98 gradient title bar (#09256C -> #98B9DF) with pixel icon and optional close [X].
 */
@Composable
fun RetroTitleBar(
    title: String,
    icon: ImageBitmap,
    modifier: Modifier = Modifier,
    isMainWindow: Boolean = false,
    onClose: (() -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(30.dp)
            .background(
                Brush.horizontalGradient(listOf(QipColors.TitleStart, QipColors.TitleEnd)),
            )
            .padding(horizontal = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RetroSprite(
            bitmap = icon,
            size = if (isMainWindow) 20.dp else 16.dp,
            contentDescription = null,
        )
        Spacer(Modifier.width(6.dp))
        BasicText(
            text = title,
            style = qipTextStyle(
                size = if (isMainWindow) 13.sp else 14.sp,
                weight = if (isMainWindow) FontWeight.Normal else FontWeight.Bold,
                color = QipColors.White,
            ),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        if (onClose != null) {
            Spacer(Modifier.width(4.dp))
            RetroCaptionCloseButton(onClick = onClose)
        }
    }
}

@Composable
private fun RetroCaptionCloseButton(onClick: () -> Unit) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    Box(
        modifier = Modifier
            .size(width = 26.dp, height = 22.dp)
            .background(QipColors.Face)
            .then(if (pressed) Modifier.retroSunken() else Modifier.retroRaised())
            .clickable(
                interactionSource = interaction,
                indication = null,
                role = Role.Button,
                onClick = onClick,
            )
            .semantics { contentDescription = "Закрыть" },
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = "✕",
            style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Ink),
            modifier = Modifier.offset { if (pressed) IntOffset(1, 1) else IntOffset.Zero },
        )
    }
}

/**
 * Rectangular Win98 3D button with crisp pressed inset bevel and optional leading sprite.
 */
@Composable
fun RetroButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    isDefault: Boolean = false,
    icon: ImageBitmap? = null,
    contentDescription: String? = null,
    minHeight: Dp = 36.dp,
    fontSize: TextUnit = 13.sp,
    textColor: Color = QipColors.Ink,
    contentPadding: PaddingValues = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val shift = if (pressed && enabled) 1.dp else 0.dp
    Box(
        modifier = modifier
            .defaultMinSize(minHeight = minHeight)
            .then(
                if (isDefault) {
                    Modifier.border(1.dp, QipColors.Ink, RectangleShape)
                } else {
                    Modifier
                },
            )
            .padding(if (isDefault) 1.dp else 0.dp)
            .background(QipColors.Face)
            .then(if (pressed && enabled) Modifier.retroSunken() else Modifier.retroRaised())
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick,
            )
            .semantics {
                if (contentDescription != null) this.contentDescription = contentDescription
            }
            .padding(contentPadding),
        contentAlignment = Alignment.Center,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.Center,
            modifier = Modifier.offset(x = shift, y = shift),
        ) {
            if (icon != null) {
                RetroSprite(
                    bitmap = icon,
                    size = 18.dp,
                    enabled = enabled,
                    contentDescription = null,
                )
                if (text.isNotEmpty()) {
                    Spacer(Modifier.width(6.dp))
                }
            }
            if (text.isNotEmpty()) {
                Box {
                    if (!enabled) {
                        BasicText(
                            text = text,
                            style = qipTextStyle(
                                size = fontSize,
                                weight = if (isDefault) FontWeight.Bold else FontWeight.Normal,
                                color = QipColors.White,
                            ),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier
                                .offset(x = 1.dp, y = 1.dp)
                                .clearAndSetSemantics {},
                        )
                    }
                    BasicText(
                        text = text,
                        style = qipTextStyle(
                            size = fontSize,
                            weight = if (isDefault) FontWeight.Bold else FontWeight.Normal,
                            color = if (enabled) textColor else QipColors.Mid,
                        ),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

/**
 * Icon-only top toolbar button matching src/ui/layout.rs. Shows bevel on press/highlight.
 */
@Composable
fun RetroIconButton(
    icon: ImageBitmap,
    contentDescription: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    active: Boolean = false,
    size: Dp = 36.dp,
    spriteSize: Dp = 20.dp,
) {
    val interaction = remember { MutableInteractionSource() }
    val pressed by interaction.collectIsPressedAsState()
    val shift = if (pressed && enabled) 1.dp else 0.dp
    Box(
        modifier = modifier
            .size(size)
            .background(QipColors.Face)
            .then(
                when {
                    (pressed && enabled) || active -> Modifier.retroSunken(singleLine = true)
                    else -> Modifier
                },
            )
            .clickable(
                interactionSource = interaction,
                indication = null,
                enabled = enabled,
                role = Role.Button,
                onClick = onClick,
            )
            .semantics { this.contentDescription = contentDescription },
        contentAlignment = Alignment.Center,
    ) {
        RetroSprite(
            bitmap = icon,
            size = spriteSize,
            enabled = enabled,
            contentDescription = null,
            modifier = Modifier.offset(x = shift, y = shift),
        )
    }
}

/**
 * Win98 etched GroupBox matching docs/settings.png (title cuts across top border).
 */
@Composable
fun RetroGroupBox(
    title: String,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Box(modifier = modifier.fillMaxWidth().padding(top = 8.dp)) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .drawBehind {
                    val s = 1.dp.toPx()
                    val w = size.width
                    val h = size.height
                    // White shadow offset down-right
                    drawRect(QipColors.White, Offset(s, s), Size(w - s, s))
                    drawRect(QipColors.White, Offset(s, s), Size(s, h - s))
                    drawRect(QipColors.White, Offset(w - s, s), Size(s, h - s))
                    drawRect(QipColors.White, Offset(s, h - s), Size(w - s, s))
                    // Mid etched border
                    drawRect(QipColors.Mid, Offset(0f, 0f), Size(w - s, s))
                    drawRect(QipColors.Mid, Offset(0f, 0f), Size(s, h - s))
                    drawRect(QipColors.Mid, Offset(w - 2 * s, 0f), Size(s, h - s))
                    drawRect(QipColors.Mid, Offset(0f, h - 2 * s), Size(w - s, s))
                }
                .padding(start = 10.dp, end = 10.dp, top = 14.dp, bottom = 10.dp),
            content = content,
        )
        BasicText(
            text = title,
            style = qipTextStyle(size = 12.sp, weight = FontWeight.Bold, color = QipColors.Ink),
            modifier = Modifier
                .padding(start = 10.dp)
                .offset(y = (-8).dp)
                .background(QipColors.Face)
                .padding(horizontal = 4.dp),
        )
    }
}

/**
 * Classic sunken square checkbox (no rounded Material 3 box).
 */
@Composable
fun RetroCheckbox(
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Row(
        modifier = modifier
            .defaultMinSize(minHeight = 32.dp)
            .toggleable(
                value = checked,
                enabled = enabled,
                role = Role.Checkbox,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onValueChange = onCheckedChange,
            )
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(16.dp)
                .background(if (enabled) QipColors.White else QipColors.Face)
                .retroSunken(),
            contentAlignment = Alignment.Center,
        ) {
            if (checked) {
                BasicText(
                    text = "✓",
                    style = qipTextStyle(
                        size = 12.sp,
                        weight = FontWeight.Bold,
                        color = if (enabled) QipColors.Ink else QipColors.Mid,
                    ),
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        BasicText(
            text = label,
            style = qipTextStyle(
                size = 13.sp,
                color = if (enabled) QipColors.Ink else QipColors.Mid,
            ),
            modifier = Modifier.weight(1f, fill = false),
        )
    }
}

/**
 * Classic Win98 sunken radio button.
 */
@Composable
fun RetroRadioButton(
    selected: Boolean,
    onClick: () -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    hint: String? = null,
    enabled: Boolean = true,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .defaultMinSize(minHeight = 32.dp)
            .selectable(
                selected = selected,
                enabled = enabled,
                role = Role.RadioButton,
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick,
            )
            .padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Canvas(modifier = Modifier.size(16.dp)) {
            val s = size.minDimension
            val center = Offset(s / 2f, s / 2f)
            val stroke = 1.dp.toPx().coerceAtLeast(1f)
            drawCircle(
                color = if (enabled) QipColors.White else QipColors.Face,
                radius = s / 2f - stroke,
                center = center,
            )
            // Classic Win98 3D sunken circular bezel: dark top-left arc, bright bottom-right arc.
            drawArc(
                color = QipColors.Mid,
                startAngle = 135f,
                sweepAngle = 180f,
                useCenter = false,
                topLeft = Offset(stroke / 2f, stroke / 2f),
                size = androidx.compose.ui.geometry.Size(s - stroke, s - stroke),
                style = androidx.compose.ui.graphics.drawscope.Stroke(stroke),
            )
            drawArc(
                color = QipColors.White,
                startAngle = -45f,
                sweepAngle = 180f,
                useCenter = false,
                topLeft = Offset(stroke / 2f, stroke / 2f),
                size = androidx.compose.ui.geometry.Size(s - stroke, s - stroke),
                style = androidx.compose.ui.graphics.drawscope.Stroke(stroke),
            )
            drawArc(
                color = QipColors.Edge,
                startAngle = 135f,
                sweepAngle = 180f,
                useCenter = false,
                topLeft = Offset(stroke * 1.5f, stroke * 1.5f),
                size = androidx.compose.ui.geometry.Size(s - stroke * 3f, s - stroke * 3f),
                style = androidx.compose.ui.graphics.drawscope.Stroke(stroke),
            )
            drawArc(
                color = QipColors.Face,
                startAngle = -45f,
                sweepAngle = 180f,
                useCenter = false,
                topLeft = Offset(stroke * 1.5f, stroke * 1.5f),
                size = androidx.compose.ui.geometry.Size(s - stroke * 3f, s - stroke * 3f),
                style = androidx.compose.ui.graphics.drawscope.Stroke(stroke),
            )
            if (selected) {
                drawCircle(
                    color = if (enabled) QipColors.Ink else QipColors.Mid,
                    radius = 3.dp.toPx(),
                    center = center,
                )
            }
        }
        Spacer(Modifier.width(8.dp))
        BasicText(
            text = label,
            style = qipTextStyle(
                size = 13.sp,
                weight = if (selected) FontWeight.Bold else FontWeight.Normal,
                color = if (enabled) QipColors.Ink else QipColors.Mid,
            ),
        )
        if (hint != null) {
            Spacer(Modifier.width(8.dp))
            BasicText(
                text = hint,
                style = qipTextStyle(
                    size = 11.sp,
                    color = if (selected && enabled) QipColors.Blue else QipColors.Sub,
                ),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

/**
 * Classic sunken white input field, zero Material underline or rounded corners.
 */
@Composable
fun RetroTextField(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    readOnly: Boolean = false,
    singleLine: Boolean = true,
    minLines: Int = 1,
    maxLines: Int = if (singleLine) 1 else Int.MAX_VALUE,
    placeholder: String = "",
    fontFamily: FontFamily = FontFamily.SansSerif,
    fontSize: TextUnit = 13.sp,
    visualTransformation: VisualTransformation = VisualTransformation.None,
    keyboardOptions: KeyboardOptions = KeyboardOptions.Default,
) {
    BasicTextField(
        value = value,
        onValueChange = onValueChange,
        enabled = enabled,
        readOnly = readOnly,
        singleLine = singleLine,
        minLines = minLines,
        maxLines = maxLines,
        textStyle = qipTextStyle(
            size = fontSize,
            color = if (enabled) QipColors.Ink else QipColors.Mid,
            fontFamily = fontFamily,
        ),
        cursorBrush = SolidColor(QipColors.Ink),
        visualTransformation = visualTransformation,
        keyboardOptions = keyboardOptions,
        modifier = modifier
            .background(if (enabled) QipColors.White else QipColors.Face)
            .retroSunken()
            .padding(horizontal = 6.dp, vertical = if (singleLine) 5.dp else 6.dp),
        decorationBox = { inner ->
            Box(
                contentAlignment = if (singleLine) Alignment.CenterStart else Alignment.TopStart,
            ) {
                if (value.isEmpty() && placeholder.isNotEmpty()) {
                    BasicText(
                        text = placeholder,
                        style = qipTextStyle(
                            size = fontSize,
                            color = QipColors.Mid,
                            fontFamily = fontFamily,
                        ),
                        maxLines = if (singleLine) 1 else 3,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                inner()
            }
        },
    )
}

/**
 * Classic sunken dropdown combo box opening a crisp raised sharp-edged popup list.
 */
@Composable
fun <T> RetroDropdown(
    items: List<T>,
    selectedIndex: Int,
    onSelect: (Int) -> Unit,
    labelOf: (T) -> String,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    var expanded by remember { mutableStateOf(false) }
    val currentLabel = items.getOrNull(selectedIndex)?.let(labelOf).orEmpty()

    Row(
        modifier = modifier
            .defaultMinSize(minHeight = 32.dp)
            .background(if (enabled) QipColors.White else QipColors.Face)
            .retroSunken()
            .clickable(enabled = enabled && items.isNotEmpty()) { expanded = true }
            .padding(start = 6.dp, end = 2.dp, top = 2.dp, bottom = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        BasicText(
            text = currentLabel,
            style = qipTextStyle(
                size = 13.sp,
                color = if (enabled) QipColors.Ink else QipColors.Mid,
            ),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Spacer(Modifier.width(4.dp))
        Box(
            modifier = Modifier
                .size(width = 20.dp, height = 24.dp)
                .background(QipColors.Face)
                .retroRaised(),
            contentAlignment = Alignment.Center,
        ) {
            BasicText(
                text = "▼",
                style = qipTextStyle(
                    size = 9.sp,
                    color = if (enabled) QipColors.Ink else QipColors.Mid,
                ),
            )
        }
    }

    if (expanded) {
        Dialog(
            onDismissRequest = { expanded = false },
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            Column(
                modifier = Modifier
                    .statusBarsPadding()
                    .navigationBarsPadding()
                    .padding(horizontal = 24.dp, vertical = 32.dp)
                    .fillMaxWidth()
                    .background(QipColors.White)
                    .border(BorderStroke(1.dp, QipColors.Ink), RectangleShape)
                    .padding(1.dp)
                    .verticalScroll(rememberScrollState()),
            ) {
                items.forEachIndexed { idx, item ->
                    val isSelected = idx == selectedIndex
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(if (isSelected) QipColors.Blue else QipColors.White)
                            .clickable {
                                expanded = false
                                onSelect(idx)
                            }
                            .padding(horizontal = 10.dp, vertical = 9.dp),
                    ) {
                        BasicText(
                            text = labelOf(item),
                            style = qipTextStyle(
                                size = 13.sp,
                                color = if (isSelected) QipColors.White else QipColors.Ink,
                            ),
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
            }
        }
    }
}

/**
 * Sharp QIP modal window frame matching Win98 popup dialogs (Settings, Routes, Add, Log, About).
 */
@Composable
fun RetroWindowDialog(
    title: String,
    icon: ImageBitmap,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    content: @Composable ColumnScope.() -> Unit,
) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false),
    ) {
        Column(
            modifier = modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .navigationBarsPadding()
                .imePadding()
                .padding(horizontal = 8.dp, vertical = 18.dp)
                .background(QipColors.Face)
                .retroRaised()
                .padding(3.dp),
        ) {
            RetroTitleBar(
                title = title,
                icon = icon,
                onClose = onDismiss,
            )
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 8.dp, vertical = 8.dp),
                content = content,
            )
        }
    }
}

/**
 * Compact classic sunken tab strip inside dialogs (Add/Edit profile).
 */
@Composable
fun RetroTabButton(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .height(32.dp)
            .background(if (selected) QipColors.PanelTop else QipColors.Face)
            .then(
                if (selected) Modifier.retroSunken(singleLine = true) else Modifier.retroRaised(),
            )
            .selectable(
                selected = selected,
                role = Role.Tab,
                onClick = onClick,
            )
            .padding(horizontal = 8.dp),
        contentAlignment = Alignment.Center,
    ) {
        BasicText(
            text = label,
            style = qipTextStyle(
                size = 12.sp,
                weight = if (selected) FontWeight.Bold else FontWeight.Normal,
                color = if (selected) QipColors.Blue else QipColors.Ink,
            ),
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
