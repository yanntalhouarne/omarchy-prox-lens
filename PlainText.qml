import QtQuick

// Safe plain-text wrapper to prevent HTML/rich-text injection from PVE guest names, notes, tags, or task logs.
Text {
  textFormat: Text.PlainText
}
