# Re-record docs/demo.gif using Charm VHS (https://github.com/charmbracelet/vhs):
#   vhs docs/demo.tape
Output docs/demo.gif

Require ./bin/wirefuse

Set Shell "bash"
Set FontSize 14
Set FontFamily "Menlo"
Set Width 1080
Set Height 680
Set Padding 20
Set Theme "Catppuccin Mocha"
Set Framerate 24
Set TypingSpeed 45ms

Type "./bin/wirefuse demo"
Sleep 400ms
Enter
Sleep 6s
