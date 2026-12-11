import QtQuick

// Procedural monochrome Proxmox-inspired interlocking chevron emblem (`><` / X)
// that scales crisply at any HiDPI bar size and follows Omarchy theme colors live.
Canvas {
  id: root
  property color iconColor: "#ffffff"
  property real strokeRatio: 0.145

  implicitWidth: 16
  implicitHeight: 16
  antialiasing: true
  renderStrategy: Canvas.Cooperative

  onIconColorChanged: requestPaint()
  onWidthChanged: requestPaint()
  onHeightChanged: requestPaint()

  onPaint: {
    var ctx = getContext("2d")
    ctx.reset()
    var w = width
    var h = height
    if (w <= 0 || h <= 0) return

    var s = Math.min(w, h)
    var ox = (w - s) / 2
    var oy = (h - s) / 2
    var lw = Math.max(1.6, s * strokeRatio)

    ctx.strokeStyle = iconColor
    ctx.lineWidth = lw
    ctx.lineCap = "round"
    ctx.lineJoin = "round"

    // Left chevron `>`
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.17, oy + s * 0.22)
    ctx.lineTo(ox + s * 0.44, oy + s * 0.50)
    ctx.lineTo(ox + s * 0.17, oy + s * 0.78)
    ctx.stroke()

    // Right chevron `<`
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.83, oy + s * 0.22)
    ctx.lineTo(ox + s * 0.56, oy + s * 0.50)
    ctx.lineTo(ox + s * 0.83, oy + s * 0.78)
    ctx.stroke()

    // Top subtle cap `v`
    ctx.globalAlpha = 0.72
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.34, oy + s * 0.15)
    ctx.lineTo(ox + s * 0.50, oy + s * 0.31)
    ctx.lineTo(ox + s * 0.66, oy + s * 0.15)
    ctx.stroke()

    // Bottom subtle cap `^`
    ctx.beginPath()
    ctx.moveTo(ox + s * 0.34, oy + s * 0.85)
    ctx.lineTo(ox + s * 0.50, oy + s * 0.69)
    ctx.lineTo(ox + s * 0.66, oy + s * 0.85)
    ctx.stroke()
  }
}
