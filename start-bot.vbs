Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "C:\Users\quham\dev\my-copilot-bot"
WshShell.Run "cmd /c npm start >> bot.log 2>&1", 0, False
