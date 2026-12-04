# Charm VHS 终端演示录制脚本模板
# 安装 vhs (https://github.com/charmbracelet/vhs) 后执行：
#   vhs docs/assets/demo.tape

Output docs/assets/demo.gif

Require obx

Set Shell "zsh"
Set FontSize 14
Set Width 1200
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Type "obx version"
Enter
Sleep 1.2s

Type "obx --help"
Enter
Sleep 2s

Type "obx tenant list"
Enter
Sleep 2s

Type "obx guard status"
Enter
Sleep 2s
