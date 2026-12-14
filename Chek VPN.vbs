' Двойной щелчок запускает сторож в трее, без чёрного окна консоли.
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("Wscript.Shell")
root = fso.GetParentFolderName(WScript.ScriptFullName)
jar = root & "\chek-vpn.jar"
If Not fso.FileExists(jar) Then
  jar = sh.ExpandEnvironmentStrings("%USERPROFILE%") & "\.chek-vpn\chek-vpn.jar"
End If
If Not fso.FileExists(jar) Then
  jar = root & "\dist\chek-vpn.jar"
End If
If Not fso.FileExists(jar) Then
  MsgBox "Не найден chek-vpn.jar. Сначала выполните scripts\build.ps1", vbExclamation, "Chek VPN"
  WScript.Quit 1
End If
javaHome = sh.Environment("PROCESS")("JAVA_HOME")
If javaHome = "" Then
  javaw = "javaw"
Else
  javaw = javaHome & "\bin\javaw.exe"
End If
sh.Run """" & javaw & """ -Djava.awt.headless=false -Xms32m -Xmx128m -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -jar """ & jar & """", 0, False
