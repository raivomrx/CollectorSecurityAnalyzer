Unicode True
!include "MUI2.nsh"

!define PRODUCT_NAME "Collector Security Analyzer (CSA)"
!define PRODUCT_VERSION "5.7.0.5.1"
!define WINDOWS_FILE_VERSION "5.7.0.501"
!define PRODUCT_PUBLISHER "Collector Security Analyzer (CSA)"
!define PRODUCT_EXE "CSA-Lab.exe"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CSA Lab"

Name "${PRODUCT_NAME}"
OutFile "..\dist\installer\CSA-Lab-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\CSA Lab"
InstallDirRegKey HKCU "Software\CollectorSecurityAnalyzer\CSA Lab" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
BrandingText "${PRODUCT_NAME}"
ShowInstDetails show
ShowUninstDetails show

!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\${PRODUCT_EXE}"
!define MUI_FINISHPAGE_RUN_TEXT "Open ${PRODUCT_NAME}"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
; Windows fixed version information needs four numeric fields.
VIProductVersion "${WINDOWS_FILE_VERSION}"
VIAddVersionKey /LANG=1033 "ProductName" "${PRODUCT_NAME}"
VIAddVersionKey /LANG=1033 "ProductVersion" "${PRODUCT_VERSION}"
VIAddVersionKey /LANG=1033 "FileVersion" "${PRODUCT_VERSION}"

Section "${PRODUCT_NAME}" SEC_MAIN
  SetShellVarContext current
  SetOutPath "$INSTDIR"
  File /r "..\dist\CSA-Lab\*.*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateDirectory "$SMPROGRAMS\CSA Lab"
  Delete "$SMPROGRAMS\CSA Lab\CSA Lab.lnk"
  Delete "$SMPROGRAMS\CSA Lab\Uninstall CSA Lab.lnk"
  CreateShortcut "$SMPROGRAMS\CSA Lab\${PRODUCT_NAME}.lnk" "$INSTDIR\${PRODUCT_EXE}"
  CreateShortcut "$SMPROGRAMS\CSA Lab\Uninstall ${PRODUCT_NAME}.lnk" "$INSTDIR\Uninstall.exe"

  WriteRegStr HKCU "Software\CollectorSecurityAnalyzer\CSA Lab" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "${PRODUCT_NAME}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${PRODUCT_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "${PRODUCT_PUBLISHER}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\${PRODUCT_EXE}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  Delete "$SMPROGRAMS\CSA Lab\${PRODUCT_NAME}.lnk"
  Delete "$SMPROGRAMS\CSA Lab\Uninstall ${PRODUCT_NAME}.lnk"
  RMDir "$SMPROGRAMS\CSA Lab"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  DeleteRegKey HKCU "Software\CollectorSecurityAnalyzer\CSA Lab"
  MessageBox MB_OK \
    "Assessment data under $LOCALAPPDATA\CSA was retained. Remove it only after export and backup."
SectionEnd
