' Double-click starts the tray app with no console window.
' Dialog text is built with ChrW so Russian stays readable on any Windows
' code page. The file itself is ASCII.
' Line 1: Не найден chek-vpn.jar.
' Line 2: Скачайте архив релиза и запустите Chek VPN.vbs из папки, где рядом лежит chek-vpn.jar.
' Line 3: Если это исходники, сначала выполните scripts\build.ps1
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("Wscript.Shell")

Function T(codes)
  Dim i, parts, text
  parts = Split(codes, ".")
  text = ""
  For i = 0 To UBound(parts)
    text = text & ChrW(CLng(parts(i)))
  Next
  T = text
End Function

root = fso.GetParentFolderName(WScript.ScriptFullName)
jar = root & "\chek-vpn.jar"
If Not fso.FileExists(jar) Then
  jar = sh.ExpandEnvironmentStrings("%USERPROFILE%") & "\.chek-vpn\chek-vpn.jar"
End If
If Not fso.FileExists(jar) Then
  jar = root & "\dist\chek-vpn.jar"
End If
If Not fso.FileExists(jar) Then
  MsgBox T("1053.1077.32.1085.1072.1081.1076.1077.1085.32.99.104.101.107.45.118.112.110.46.106.97.114.46") & vbCrLf & vbCrLf & T("1057.1082.1072.1095.1072.1081.1090.1077.32.1072.1088.1093.1080.1074.32.1088.1077.1083.1080.1079.1072.32.1080.32.1079.1072.1087.1091.1089.1090.1080.1090.1077.32.67.104.101.107.32.86.80.78.46.118.98.115.32.1080.1079.32.1087.1072.1087.1082.1080.44.32.1075.1076.1077.32.1088.1103.1076.1086.1084.32.1083.1077.1078.1080.1090.32.99.104.101.107.45.118.112.110.46.106.97.114.46") & vbCrLf & vbCrLf & T("1045.1089.1083.1080.32.1101.1090.1086.32.1080.1089.1093.1086.1076.1085.1080.1082.1080.44.32.1089.1085.1072.1095.1072.1083.1072.32.1074.1099.1087.1086.1083.1085.1080.1090.1077.32.115.99.114.105.112.116.115.92.98.117.105.108.100.46.112.115.49"), vbExclamation, "Chek VPN"
  WScript.Quit 1
End If
javaHome = sh.Environment("PROCESS")("JAVA_HOME")
If javaHome = "" Then
  javaw = "javaw"
Else
  javaw = javaHome & "\bin\javaw.exe"
End If
sh.Run """" & javaw & """ -Djava.awt.headless=false -Xms32m -Xmx128m -XX:+UseSerialGC -XX:TieredStopAtLevel=1 -jar """ & jar & """", 0, False
