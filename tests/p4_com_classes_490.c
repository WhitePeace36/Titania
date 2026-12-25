/*
 * Topic 490 unit test: all 46 remaining non-WinRT P4 COM classes across 17 isolated DLLs:
 *   dxdiagn (1), gameux (2), wuapi (5), msado15 (6), oledb32 (5), msdasql (2),
 *   dhtmled.ocx (2), msvdsp (2), mfwmaaec (1), msttsengine (1), objsel (1), rtscom (1),
 *   msident (1), dsuiext (1), mmcndmgr (1), sapi (12), dx8vb (2).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, #cond); \
        fails++; \
    } \
} while (0)

#define DEF_GUID(name, a, b, c, d0, d1, d2, d3, d4, d5, d6, d7) \
    static const GUID name = { a, b, c, { d0, d1, d2, d3, d4, d5, d6, d7 } }

DEF_GUID(IID_Bogus_,                   0xDEAD0490, 0xBEEF, 0x4900, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88);
DEF_GUID(IID_IObjectSafety_,           0xCB5BDC81, 0x93C1, 0x11CF, 0x8F, 0x20, 0x00, 0x80, 0x5F, 0x2C, 0xD0, 0x64);
DEF_GUID(IID_IServiceProvider_,        0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);

/* Interface IIDs */
DEF_GUID(IID_IDxDiagProvider_,         0x9C6B4CB0, 0x23F8, 0x49CC, 0xA3, 0xED, 0x45, 0xA5, 0x50, 0x00, 0xA6, 0xD2);
DEF_GUID(IID_IDxDiagContainer_,        0x7D0F462F, 0x4064, 0x4862, 0xBC, 0x7F, 0x93, 0x3E, 0x50, 0x58, 0xC1, 0x0F);
DEF_GUID(IID_IGameExplorer_,           0xE7B2FB72, 0xD728, 0x49B3, 0xA5, 0xF2, 0x18, 0xEB, 0xF5, 0xF1, 0x34, 0x9E);
DEF_GUID(IID_IGameExplorer2_,          0x86874AA7, 0xA1ED, 0x450D, 0xA7, 0xEB, 0xB8, 0x9E, 0x20, 0xB2, 0xFF, 0xF3);
DEF_GUID(IID_IGameStatistics_,         0x3887C9CA, 0x04A0, 0x42AE, 0xBC, 0x4C, 0x5F, 0xA6, 0xC7, 0x72, 0x11, 0x45);
DEF_GUID(IID_IGameStatisticsMgr_,      0xAFF3EA11, 0xE70E, 0x407D, 0x95, 0xDD, 0x35, 0xE6, 0x12, 0xC4, 0x1C, 0xE2);
DEF_GUID(IID_IAutomaticUpdates_,       0x673425BF, 0xC082, 0x4C7C, 0xBD, 0xFD, 0x56, 0x94, 0x64, 0xB8, 0xE0, 0xCE);
DEF_GUID(IID_ISystemInformation_,      0xADE87BF7, 0x7B56, 0x4275, 0x8F, 0xAB, 0xB9, 0xB0, 0xE5, 0x91, 0x84, 0x4B);
DEF_GUID(IID_IUpdateInstaller_,        0x7B929C68, 0xCCDC, 0x4226, 0x96, 0xB1, 0x87, 0x24, 0x60, 0x0B, 0x54, 0xC2);
DEF_GUID(IID_IUpdateSession_,          0x816858A4, 0x260D, 0x4260, 0x93, 0x3A, 0x25, 0x85, 0xF1, 0xAB, 0xC7, 0x6B);
DEF_GUID(IID_IWindowsUpdateAgentInfo_, 0x85713FA1, 0x7796, 0x4FA2, 0xBE, 0x3B, 0xE2, 0xD6, 0x12, 0x4D, 0xD3, 0x73);
DEF_GUID(IID__Connection_,             0x00000550, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID__Command_,                0xB08400BD, 0xF9D1, 0x4D02, 0xB8, 0x56, 0x71, 0xD5, 0xDB, 0xA1, 0x23, 0xE9);
DEF_GUID(IID__Parameter_,              0x0000050C, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID__Record_,                 0x00000562, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID__Recordset_,              0x00000556, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID__Stream_,                 0x00000565, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(IID_IDataSourceLocator_,      0x2206CCB2, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(IID_IDBPromptInitialize_,     0x2206CCB0, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(IID_IDataInitialize_,         0x2206CCB1, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(IID_IDataConvert_,            0x0C733A8D, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDCInfo_,                 0x0C733A9C, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IErrorRecords_,           0x0C733A67, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IRowPosition_,            0x0C733A94, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDBInitialize_,           0x0C733A8B, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDBProperties_,           0x0C733A8A, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_ISourcesRowset_,          0x0C733A1E, 0x2A1C, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(IID_IDHTMLSafe_,              0xCE04B590, 0x2B1F, 0x11D2, 0x8D, 0x1E, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
DEF_GUID(IID_IDHTMLEdit_,              0xCE04B591, 0x2B1F, 0x11D2, 0x8D, 0x1E, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
DEF_GUID(IID_IMediaObject_,            0xD8AD0F58, 0x5494, 0x4102, 0x97, 0xC5, 0xEC, 0x79, 0x8E, 0x59, 0xBC, 0xF4);
DEF_GUID(IID_IMFTransform_,            0xBF94C121, 0x5B05, 0x4E6F, 0x80, 0x00, 0xBA, 0x59, 0x89, 0x61, 0x41, 0x4D);
DEF_GUID(IID_ISpTTSEngine_,            0xA74D7C8E, 0x4CC5, 0x4F2F, 0xA6, 0xEB, 0x80, 0x4D, 0xEE, 0x18, 0x50, 0x0E);
DEF_GUID(IID_ISpObjectWithToken_,      0x5B559F40, 0xE952, 0x11D2, 0xBB, 0x91, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEF_GUID(IID_IDsObjectPicker_,         0x0C87E64E, 0x3B7A, 0x11D2, 0xB9, 0xE0, 0x00, 0xC0, 0x4F, 0xD8, 0xDB, 0xF7);
DEF_GUID(IID_IRealTimeStylus_,         0xA8BB5D22, 0x3144, 0x4A7B, 0x93, 0xCD, 0xF3, 0x4A, 0x16, 0xBE, 0x51, 0x3A);
DEF_GUID(IID_IUserIdentity_,           0xA9AE6C8E, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
DEF_GUID(IID_IUserIdentityManager_,    0xA9AE6C90, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
DEF_GUID(IID_IDsDisplaySpecifier_,     0x1AB4A8C0, 0x6A0B, 0x11D2, 0xAD, 0x49, 0x00, 0xC0, 0x4F, 0xA3, 0x1A, 0x86);
DEF_GUID(IID_IMMCVersionInfo_,         0xA8D2C5FE, 0xCDCB, 0x4B9D, 0xBD, 0xE5, 0xA2, 0x73, 0x43, 0xFF, 0x54, 0xBC);
DEF_GUID(IID_ISpDataKey_,              0x14056581, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEF_GUID(IID_ISpObjectTokenCategory_,  0x2D3D3845, 0x39AF, 0x4850, 0xBB, 0xF9, 0x40, 0xB4, 0x97, 0x80, 0x01, 0x1D);
DEF_GUID(IID_ISpObjectToken_,          0x14056589, 0xE16C, 0x11D2, 0xBB, 0x90, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEF_GUID(IID_IEnumSpObjectTokens_,     0x06B64F9E, 0x7FDA, 0x11D2, 0xB4, 0xF2, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(IID_ISpResourceManager_,      0x93384E18, 0x5014, 0x43D5, 0xAD, 0xBB, 0xA7, 0x8E, 0x05, 0x59, 0x26, 0xBD);
DEF_GUID(IID_ISpStream_,               0x12E3CCA9, 0x7518, 0x44C5, 0xA5, 0xE7, 0xBA, 0x5A, 0x79, 0xCB, 0x92, 0x9E);
DEF_GUID(IID_ISpMMSysAudio_,           0x15806F6E, 0x1D70, 0x4B48, 0x98, 0xE6, 0x3B, 0x1A, 0x00, 0x75, 0x09, 0xAB);
DEF_GUID(IID_ISpVoice_,                0x6C44DF74, 0x72B9, 0x4992, 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4);
DEF_GUID(IID_ISpeechVoice_,            0x269316D8, 0x57BD, 0x11D2, 0x9E, 0xEE, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(IID_ISpRecognizer_,           0xC2B5F241, 0xDAA0, 0x4507, 0x9E, 0x16, 0x5A, 0x1E, 0xAA, 0x2B, 0x7A, 0x5C);
DEF_GUID(IID_ID3DX8_,                  0x3AC50043, 0xCF82, 0x4C44, 0x86, 0x2E, 0xB2, 0x06, 0xB4, 0xF0, 0x33, 0x01);
DEF_GUID(IID_IDirectX8_,               0xE7FF1301, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);

/* All 46 CLSIDs */
DEF_GUID(CLSID_DxDiagProvider_,        0xA65B8071, 0x3BFE, 0x4213, 0x9A, 0x5B, 0x49, 0x1D, 0xA4, 0x46, 0x1C, 0xA7);
DEF_GUID(CLSID_GameExplorer_,          0x9A5EA990, 0x3034, 0x4D6F, 0x91, 0x28, 0x01, 0xF3, 0xC6, 0x10, 0x22, 0xBC);
DEF_GUID(CLSID_GameStatistics_,        0xDBC85A2C, 0xC0DC, 0x4961, 0xB6, 0xE2, 0xD2, 0x8B, 0x62, 0xC1, 0x1A, 0xD4);
DEF_GUID(CLSID_AutomaticUpdates_,      0xBFE18E9C, 0x6D87, 0x4450, 0xB3, 0x7C, 0xE0, 0x2F, 0x0B, 0x37, 0x38, 0x03);
DEF_GUID(CLSID_SystemInformation_,     0xC01B9BA0, 0xBEA7, 0x41BA, 0xB6, 0x04, 0xD0, 0xA3, 0x6F, 0x46, 0x91, 0x33);
DEF_GUID(CLSID_UpdateInstaller_,       0xD2E0FE7F, 0xD23E, 0x48E1, 0x93, 0xC0, 0x6F, 0xA8, 0xCC, 0x34, 0x64, 0x74);
DEF_GUID(CLSID_UpdateSession_,         0x4CB43D7F, 0x7EEE, 0x4906, 0x86, 0x98, 0x60, 0xDA, 0x1C, 0x38, 0xF2, 0xFE);
DEF_GUID(CLSID_WindowsUpdateAgentInfo_,0xC2E88C2F, 0x6F5B, 0x4AAA, 0x89, 0x4B, 0x55, 0xC8, 0x47, 0xAD, 0x3A, 0x2D);
DEF_GUID(CLSID_ADOCommand_,            0x00000507, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADOConnection_,         0x00000514, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADOParameter_,          0x0000050B, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADORecord_,             0x00000560, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADORecordset_,          0x00000535, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_ADOStream_,             0x00000566, 0x0000, 0x0010, 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4);
DEF_GUID(CLSID_DataLinks_,             0x2206CDB2, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(CLSID_MSDAINITIALIZE_,        0x2206CDB0, 0x19C1, 0x11D1, 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29);
DEF_GUID(CLSID_OLEDB_CONVERSIONLIB_,   0xC8B522D1, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_OLEDB_EXTENDEDERRINFO_, 0xC8B522CF, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_OLEDB_ROWPOSITIONLIB_,  0x2048EEE6, 0x7FA2, 0x11D0, 0x9E, 0x6A, 0x00, 0xA0, 0xC9, 0x13, 0x8C, 0x29);
DEF_GUID(CLSID_MSDASQL_,               0xC8B522CB, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_MSDASQLEnumerator_,     0xC8B522CD, 0x5CF3, 0x11CE, 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D);
DEF_GUID(CLSID_DHTMLEdit_,             0x2D360200, 0xFFF5, 0x11D1, 0x8D, 0x03, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
DEF_GUID(CLSID_DHTMLSafe_,             0x2D360201, 0xFFF5, 0x11D1, 0x8D, 0x03, 0x00, 0xA0, 0xC9, 0x59, 0xBC, 0x0A);
DEF_GUID(CLSID_CColorControlDmo_,      0x798059F0, 0x89CA, 0x4160, 0xB3, 0x25, 0xAE, 0xB4, 0x8E, 0xFE, 0x4F, 0x9A);
DEF_GUID(CLSID_CFrameRateConvertDmo_,  0x01F36CE2, 0x0907, 0x4D8B, 0x97, 0x9D, 0xF1, 0x51, 0xBE, 0x91, 0xC8, 0x83);
DEF_GUID(CLSID_CWMAudioAEC_,           0x745057C7, 0xF353, 0x4F2D, 0xA7, 0xEE, 0x58, 0x43, 0x44, 0x77, 0x73, 0x0E);
DEF_GUID(CLSID_TTSEngineCom_,          0xC64501F6, 0xE6E6, 0x451F, 0xA1, 0x50, 0x25, 0xD0, 0x83, 0x9B, 0xC5, 0x10);
DEF_GUID(CLSID_DsObjectPicker_,        0x17D6CCD8, 0x3B7B, 0x11D2, 0xB9, 0xE0, 0x00, 0xC0, 0x4F, 0xD8, 0xDB, 0xF7);
DEF_GUID(CLSID_RealTimeStylus_,        0xE26B366D, 0xF998, 0x43CE, 0x83, 0x6F, 0xCB, 0x6D, 0x90, 0x44, 0x32, 0xB0);
DEF_GUID(CLSID_UserIdentityManager_,   0xA9AE6C91, 0x1D1B, 0x11D2, 0xB2, 0x1A, 0x00, 0xC0, 0x4F, 0xA3, 0x57, 0xFA);
DEF_GUID(CLSID_DisplaySpecifier_,      0x1AB4A8C0, 0x6A0B, 0x11D2, 0xAD, 0x49, 0x00, 0xC0, 0x4F, 0xA3, 0x1A, 0x86);
DEF_GUID(CLSID_MMCVersionInfo_,        0xD6FEDB1D, 0xCF21, 0x4BD9, 0xAF, 0x3B, 0xC5, 0x46, 0x8E, 0x9C, 0x66, 0x84);
DEF_GUID(CLSID_SpDataKey_,             0xD9F6EE60, 0x58C9, 0x458B, 0x88, 0xE1, 0x2F, 0x90, 0x8F, 0xD7, 0xF8, 0x7C);
DEF_GUID(CLSID_SpFileStream_,          0x947812B3, 0x2AE1, 0x4644, 0xBA, 0x86, 0x9E, 0x90, 0xDE, 0xD7, 0xEC, 0x91);
DEF_GUID(CLSID_SpMMAudioEnum_,         0xAB1890A0, 0xE91F, 0x11D2, 0xBB, 0x91, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0xC0);
DEF_GUID(CLSID_SpMMAudioIn_,           0xCF3D2E50, 0x53F2, 0x11D2, 0x96, 0x0C, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
DEF_GUID(CLSID_SpMMAudioOut_,          0xA8C680EB, 0x3D32, 0x11D2, 0x9E, 0xE7, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(CLSID_SpObjectToken_,         0xEF411752, 0x3736, 0x4CB4, 0x9C, 0x8C, 0x8E, 0xF4, 0xCC, 0xB5, 0x8E, 0xFE);
DEF_GUID(CLSID_SpObjectTokenCategory_, 0xA910187F, 0x0C7A, 0x45AC, 0x92, 0xCC, 0x59, 0xED, 0xAF, 0xB7, 0x7B, 0x53);
DEF_GUID(CLSID_SpObjectTokenEnum_,     0x3918D75F, 0x0ACB, 0x41F2, 0xB7, 0x33, 0x92, 0xAA, 0x15, 0xBC, 0xEC, 0xF6);
DEF_GUID(CLSID_SpResourceManager_,     0x96749373, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(CLSID_SpSharedRecognizer_,    0x3BEE4890, 0x4FE9, 0x4A37, 0x8C, 0x1E, 0x5E, 0x7E, 0x12, 0x79, 0x1C, 0x1F);
DEF_GUID(CLSID_SpStream_,              0x715D9C59, 0x4442, 0x11D2, 0x96, 0x05, 0x00, 0xC0, 0x4F, 0x8E, 0xE6, 0x28);
DEF_GUID(CLSID_SpVoice_,               0x96749377, 0x3391, 0x11D2, 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96);
DEF_GUID(CLSID_D3DX8_,                 0x58356C5D, 0x0BFD, 0x48ED, 0x93, 0xC5, 0xF4, 0x52, 0x0B, 0x62, 0x33, 0xDE);
DEF_GUID(CLSID_DirectX8_,              0xE7FF1300, 0x96A5, 0x11D3, 0xAC, 0x85, 0x00, 0xC0, 0x4F, 0xC2, 0xC6, 0x02);

/* C vtable helper typedefs for behavioral tests */
typedef struct {
    DWORD dwSize;
    DWORD dwDxDiagHeaderVersion;
    BOOL  bAllowWHQLChecks;
    void *pReserved;
} T_DXDIAG_INIT_PARAMS;

typedef struct T_IDxDiagContainer T_IDxDiagContainer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagContainer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagContainer *);
    ULONG   (WINAPI *Release)(T_IDxDiagContainer *);
    HRESULT (WINAPI *GetNumberOfChildContainers)(T_IDxDiagContainer *, DWORD *);
    HRESULT (WINAPI *EnumChildContainerNames)(T_IDxDiagContainer *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetChildContainer)(T_IDxDiagContainer *, const WCHAR *, T_IDxDiagContainer **);
    HRESULT (WINAPI *GetNumberOfProps)(T_IDxDiagContainer *, DWORD *);
    HRESULT (WINAPI *EnumPropNames)(T_IDxDiagContainer *, DWORD, WCHAR *, DWORD);
    HRESULT (WINAPI *GetProp)(T_IDxDiagContainer *, const WCHAR *, VARIANT *);
} T_IDxDiagContainerVtbl;
struct T_IDxDiagContainer { const T_IDxDiagContainerVtbl *lpVtbl; };

typedef struct T_IDxDiagProvider T_IDxDiagProvider;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDxDiagProvider *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDxDiagProvider *);
    ULONG   (WINAPI *Release)(T_IDxDiagProvider *);
    HRESULT (WINAPI *Initialize)(T_IDxDiagProvider *, T_DXDIAG_INIT_PARAMS *);
    HRESULT (WINAPI *GetRootContainer)(T_IDxDiagProvider *, T_IDxDiagContainer **);
} T_IDxDiagProviderVtbl;
struct T_IDxDiagProvider { const T_IDxDiagProviderVtbl *lpVtbl; };

typedef struct T_IGameExplorer T_IGameExplorer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGameExplorer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGameExplorer *);
    ULONG   (WINAPI *Release)(T_IGameExplorer *);
    HRESULT (WINAPI *AddGame)(T_IGameExplorer *, BSTR, BSTR, DWORD, GUID *);
    HRESULT (WINAPI *RemoveGame)(T_IGameExplorer *, GUID);
    HRESULT (WINAPI *UpdateGame)(T_IGameExplorer *, GUID);
    HRESULT (WINAPI *VerifyAccess)(T_IGameExplorer *, BSTR, BOOL *);
} T_IGameExplorerVtbl;
struct T_IGameExplorer { const T_IGameExplorerVtbl *lpVtbl; };

typedef struct T_IGameExplorer2 T_IGameExplorer2;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGameExplorer2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGameExplorer2 *);
    ULONG   (WINAPI *Release)(T_IGameExplorer2 *);
    HRESULT (WINAPI *InstallGame)(T_IGameExplorer2 *, const WCHAR *, const WCHAR *, DWORD);
    HRESULT (WINAPI *UninstallGame)(T_IGameExplorer2 *, const WCHAR *);
    HRESULT (WINAPI *CheckAccess)(T_IGameExplorer2 *, const WCHAR *, BOOL *);
} T_IGameExplorer2Vtbl;
struct T_IGameExplorer2 { const T_IGameExplorer2Vtbl *lpVtbl; };

typedef struct T_IGameStatistics T_IGameStatistics;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGameStatistics *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGameStatistics *);
    ULONG   (WINAPI *Release)(T_IGameStatistics *);
    HRESULT (WINAPI *GetMaxCategoryLength)(T_IGameStatistics *, UINT *);
    HRESULT (WINAPI *GetMaxNameLength)(T_IGameStatistics *, UINT *);
    HRESULT (WINAPI *GetMaxValueLength)(T_IGameStatistics *, UINT *);
    HRESULT (WINAPI *GetMaxCategories)(T_IGameStatistics *, WORD *);
    HRESULT (WINAPI *GetMaxStatsPerCategory)(T_IGameStatistics *, WORD *);
    HRESULT (WINAPI *SetCategoryTitle)(T_IGameStatistics *, WORD, const WCHAR *);
    HRESULT (WINAPI *GetCategoryTitle)(T_IGameStatistics *, WORD, WCHAR **);
    HRESULT (WINAPI *GetStatistic)(T_IGameStatistics *, WORD, WORD, WCHAR **, WCHAR **);
    HRESULT (WINAPI *SetStatistic)(T_IGameStatistics *, WORD, WORD, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *Save)(T_IGameStatistics *, BOOL);
    HRESULT (WINAPI *SetLastPlayedCategory)(T_IGameStatistics *, UINT);
    HRESULT (WINAPI *GetLastPlayedCategory)(T_IGameStatistics *, UINT *);
} T_IGameStatisticsVtbl;
struct T_IGameStatistics { const T_IGameStatisticsVtbl *lpVtbl; };

typedef struct T_IGameStatisticsMgr T_IGameStatisticsMgr;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IGameStatisticsMgr *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IGameStatisticsMgr *);
    ULONG   (WINAPI *Release)(T_IGameStatisticsMgr *);
    HRESULT (WINAPI *GetGameStatistics)(T_IGameStatisticsMgr *, const WCHAR *, DWORD, DWORD *, T_IGameStatistics **);
    HRESULT (WINAPI *RemoveGameStatistics)(T_IGameStatisticsMgr *, const WCHAR *);
} T_IGameStatisticsMgrVtbl;
struct T_IGameStatisticsMgr { const T_IGameStatisticsMgrVtbl *lpVtbl; };

typedef struct T_ISystemInformation T_ISystemInformation;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISystemInformation *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISystemInformation *);
    ULONG   (WINAPI *Release)(T_ISystemInformation *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ISystemInformation *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ISystemInformation *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ISystemInformation *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ISystemInformation *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_OemHardwareSupportLink)(T_ISystemInformation *, BSTR *);
    HRESULT (WINAPI *get_RebootRequired)(T_ISystemInformation *, VARIANT_BOOL *);
} T_ISystemInformationVtbl;
struct T_ISystemInformation { const T_ISystemInformationVtbl *lpVtbl; };

typedef struct T_IWindowsUpdateAgentInfo T_IWindowsUpdateAgentInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IWindowsUpdateAgentInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IWindowsUpdateAgentInfo *);
    ULONG   (WINAPI *Release)(T_IWindowsUpdateAgentInfo *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IWindowsUpdateAgentInfo *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IWindowsUpdateAgentInfo *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IWindowsUpdateAgentInfo *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IWindowsUpdateAgentInfo *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetInfo)(T_IWindowsUpdateAgentInfo *, VARIANT, VARIANT *);
} T_IWindowsUpdateAgentInfoVtbl;
struct T_IWindowsUpdateAgentInfo { const T_IWindowsUpdateAgentInfoVtbl *lpVtbl; };

typedef struct T_IUpdateSession T_IUpdateSession;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IUpdateSession *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IUpdateSession *);
    ULONG   (WINAPI *Release)(T_IUpdateSession *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IUpdateSession *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IUpdateSession *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IUpdateSession *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IUpdateSession *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_ClientApplicationID)(T_IUpdateSession *, BSTR *);
    HRESULT (WINAPI *put_ClientApplicationID)(T_IUpdateSession *, BSTR);
    HRESULT (WINAPI *get_ReadOnly)(T_IUpdateSession *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_WebProxy)(T_IUpdateSession *, IUnknown **);
    HRESULT (WINAPI *put_WebProxy)(T_IUpdateSession *, IUnknown *);
    HRESULT (WINAPI *CreateUpdateSearcher)(T_IUpdateSession *, IUnknown **);
    HRESULT (WINAPI *CreateUpdateDownloader)(T_IUpdateSession *, IUnknown **);
    HRESULT (WINAPI *CreateUpdateInstaller)(T_IUpdateSession *, IUnknown **);
} T_IUpdateSessionVtbl;
struct T_IUpdateSession { const T_IUpdateSessionVtbl *lpVtbl; };

typedef struct T_ADOStream T_ADOStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOStream *);
    ULONG   (WINAPI *Release)(T_ADOStream *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOStream *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOStream *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOStream *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOStream *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Size)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *get_EOS)(T_ADOStream *, VARIANT_BOOL *);
    HRESULT (WINAPI *get_Position)(T_ADOStream *, LONG_PTR *);
    HRESULT (WINAPI *put_Position)(T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *get_Type)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Type)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_LineSeparator)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_LineSeparator)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_State)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *get_Mode)(T_ADOStream *, LONG *);
    HRESULT (WINAPI *put_Mode)(T_ADOStream *, LONG);
    HRESULT (WINAPI *get_Charset)(T_ADOStream *, BSTR *);
    HRESULT (WINAPI *put_Charset)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *Read)(T_ADOStream *, LONG, VARIANT *);
    HRESULT (WINAPI *Open)(T_ADOStream *, VARIANT, LONG, LONG, BSTR, BSTR);
    HRESULT (WINAPI *Close)(T_ADOStream *);
    HRESULT (WINAPI *SkipLine)(T_ADOStream *);
    HRESULT (WINAPI *Write)(T_ADOStream *, VARIANT);
    HRESULT (WINAPI *SetEOS)(T_ADOStream *);
    HRESULT (WINAPI *CopyTo)(T_ADOStream *, T_ADOStream *, LONG_PTR);
    HRESULT (WINAPI *Flush)(T_ADOStream *);
    HRESULT (WINAPI *SaveToFile)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *LoadFromFile)(T_ADOStream *, BSTR);
    HRESULT (WINAPI *ReadText)(T_ADOStream *, LONG, BSTR *);
    HRESULT (WINAPI *WriteText)(T_ADOStream *, BSTR, LONG);
    HRESULT (WINAPI *Cancel)(T_ADOStream *);
} T_ADOStreamVtbl;
struct T_ADOStream { const T_ADOStreamVtbl *lpVtbl; };

typedef struct T_ADOConnection T_ADOConnection;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOConnection *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOConnection *);
    ULONG   (WINAPI *Release)(T_ADOConnection *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOConnection *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOConnection *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOConnection *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOConnection *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Properties)(T_ADOConnection *, IUnknown **);
    HRESULT (WINAPI *get_ConnectionString)(T_ADOConnection *, BSTR *);
    HRESULT (WINAPI *put_ConnectionString)(T_ADOConnection *, BSTR);
    HRESULT (WINAPI *get_CommandTimeout)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_CommandTimeout)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_ConnectionTimeout)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_ConnectionTimeout)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_Version)(T_ADOConnection *, BSTR *);
    HRESULT (WINAPI *Close)(T_ADOConnection *);
    HRESULT (WINAPI *Execute)(T_ADOConnection *, BSTR, VARIANT *, LONG, IUnknown **);
    HRESULT (WINAPI *BeginTrans)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *CommitTrans)(T_ADOConnection *);
    HRESULT (WINAPI *RollbackTrans)(T_ADOConnection *);
    HRESULT (WINAPI *Open)(T_ADOConnection *, BSTR, BSTR, BSTR, LONG);
    HRESULT (WINAPI *get_Errors)(T_ADOConnection *, IUnknown **);
    HRESULT (WINAPI *get_DefaultDatabase)(T_ADOConnection *, BSTR *);
    HRESULT (WINAPI *put_DefaultDatabase)(T_ADOConnection *, BSTR);
    HRESULT (WINAPI *get_IsolationLevel)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_IsolationLevel)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_Attributes)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_Attributes)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_CursorLocation)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_CursorLocation)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_Mode)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *put_Mode)(T_ADOConnection *, LONG);
    HRESULT (WINAPI *get_Provider)(T_ADOConnection *, BSTR *);
    HRESULT (WINAPI *put_Provider)(T_ADOConnection *, BSTR);
    HRESULT (WINAPI *get_State)(T_ADOConnection *, LONG *);
    HRESULT (WINAPI *OpenSchema)(T_ADOConnection *, LONG, VARIANT, VARIANT, IUnknown **);
    HRESULT (WINAPI *Cancel)(T_ADOConnection *);
} T_ADOConnectionVtbl;
struct T_ADOConnection { const T_ADOConnectionVtbl *lpVtbl; };

typedef struct T_IMMCVersionInfo T_IMMCVersionInfo;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMMCVersionInfo *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMMCVersionInfo *);
    ULONG   (WINAPI *Release)(T_IMMCVersionInfo *);
    HRESULT (WINAPI *GetMMCVersion)(T_IMMCVersionInfo *, LONG *, LONG *);
} T_IMMCVersionInfoVtbl;
struct T_IMMCVersionInfo { const T_IMMCVersionInfoVtbl *lpVtbl; };

typedef struct T_ISpDataKey T_ISpDataKey;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpDataKey *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpDataKey *);
    ULONG   (WINAPI *Release)(T_ISpDataKey *);
    HRESULT (WINAPI *SetData)(T_ISpDataKey *, const WCHAR *, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(T_ISpDataKey *, const WCHAR *, ULONG *, BYTE *);
    HRESULT (WINAPI *SetStringValue)(T_ISpDataKey *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetStringValue)(T_ISpDataKey *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetDWORD)(T_ISpDataKey *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetDWORD)(T_ISpDataKey *, const WCHAR *, DWORD *);
    HRESULT (WINAPI *OpenKey)(T_ISpDataKey *, const WCHAR *, T_ISpDataKey **);
    HRESULT (WINAPI *CreateKey)(T_ISpDataKey *, const WCHAR *, T_ISpDataKey **);
    HRESULT (WINAPI *DeleteKey)(T_ISpDataKey *, const WCHAR *);
    HRESULT (WINAPI *DeleteValue)(T_ISpDataKey *, const WCHAR *);
    HRESULT (WINAPI *EnumKeys)(T_ISpDataKey *, ULONG, WCHAR **);
    HRESULT (WINAPI *EnumValues)(T_ISpDataKey *, ULONG, WCHAR **);
} T_ISpDataKeyVtbl;
struct T_ISpDataKey { const T_ISpDataKeyVtbl *lpVtbl; };

typedef struct T_IMediaObject T_IMediaObject;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObject *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObject *);
    ULONG   (WINAPI *Release)(T_IMediaObject *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObject *, DWORD *, DWORD *);
} T_IMediaObjectVtbl;
struct T_IMediaObject { const T_IMediaObjectVtbl *lpVtbl; };

static void test_all_46_creation_and_dlls(void)
{
    struct {
        const char *name;
        const char *dll;
        const GUID *clsid;
        const GUID *iid;
        const GUID *alt_iid;
    } cases[] = {
        { "DxDiagProvider",          "dxdiagn.dll",     &CLSID_DxDiagProvider_,        &IID_IDxDiagProvider_,        NULL },
        { "GameExplorer",            "gameux.dll",      &CLSID_GameExplorer_,          &IID_IGameExplorer_,          &IID_IGameExplorer2_ },
        { "GameStatistics",          "gameux.dll",      &CLSID_GameStatistics_,        &IID_IGameStatisticsMgr_,     NULL },
        { "AutomaticUpdates",        "wuapi.dll",       &CLSID_AutomaticUpdates_,      &IID_IAutomaticUpdates_,      &IID_IDispatch },
        { "SystemInformation",       "wuapi.dll",       &CLSID_SystemInformation_,     &IID_ISystemInformation_,     &IID_IDispatch },
        { "UpdateInstaller",         "wuapi.dll",       &CLSID_UpdateInstaller_,       &IID_IUpdateInstaller_,       &IID_IDispatch },
        { "UpdateSession",           "wuapi.dll",       &CLSID_UpdateSession_,         &IID_IUpdateSession_,         &IID_IDispatch },
        { "WindowsUpdateAgentInfo",  "wuapi.dll",       &CLSID_WindowsUpdateAgentInfo_,&IID_IWindowsUpdateAgentInfo_,&IID_IDispatch },
        { "ADO.Command",             "msado15.dll",     &CLSID_ADOCommand_,            &IID__Command_,               &IID_IDispatch },
        { "ADO.Connection",          "msado15.dll",     &CLSID_ADOConnection_,         &IID__Connection_,            &IID_IDispatch },
        { "ADO.Parameter",           "msado15.dll",     &CLSID_ADOParameter_,          &IID__Parameter_,             &IID_IDispatch },
        { "ADO.Record",              "msado15.dll",     &CLSID_ADORecord_,             &IID__Record_,                &IID_IDispatch },
        { "ADO.Recordset",           "msado15.dll",     &CLSID_ADORecordset_,          &IID__Recordset_,             &IID_IDispatch },
        { "ADO.Stream",              "msado15.dll",     &CLSID_ADOStream_,             &IID__Stream_,                &IID_IDispatch },
        { "DataLinks",               "oledb32.dll",     &CLSID_DataLinks_,             &IID_IDataSourceLocator_,     &IID_IDataInitialize_ },
        { "MSDAINITIALIZE",          "oledb32.dll",     &CLSID_MSDAINITIALIZE_,        &IID_IDataInitialize_,        NULL },
        { "OLEDB_CONVERSIONLIBRARY", "oledb32.dll",     &CLSID_OLEDB_CONVERSIONLIB_,   &IID_IDataConvert_,           &IID_IDCInfo_ },
        { "OLEDB_EXTENDEDERRORINFO", "oledb32.dll",     &CLSID_OLEDB_EXTENDEDERRINFO_, &IID_IErrorRecords_,          &IID_IErrorInfo },
        { "OLEDB_ROWPOSITIONLIBRARY","oledb32.dll",     &CLSID_OLEDB_ROWPOSITIONLIB_,  &IID_IRowPosition_,           NULL },
        { "MSDASQL",                 "msdasql.dll",     &CLSID_MSDASQL_,               &IID_IDBInitialize_,          &IID_IDBProperties_ },
        { "MSDASQLEnumerator",       "msdasql.dll",     &CLSID_MSDASQLEnumerator_,     &IID_ISourcesRowset_,         &IID_IDBInitialize_ },
        { "DHTMLEdit",               "dhtmled.ocx",     &CLSID_DHTMLEdit_,             &IID_IDHTMLEdit_,             &IID_IObjectSafety_ },
        { "DHTMLSafe",               "dhtmled.ocx",     &CLSID_DHTMLSafe_,             &IID_IDHTMLSafe_,             &IID_IObjectSafety_ },
        { "CColorControlDmo",        "msvdsp.dll",      &CLSID_CColorControlDmo_,      &IID_IMediaObject_,           &IID_IMFTransform_ },
        { "CFrameRateConvertDmo",    "msvdsp.dll",      &CLSID_CFrameRateConvertDmo_,  &IID_IMediaObject_,           &IID_IMFTransform_ },
        { "CWMAudioAEC",             "mfwmaaec.dll",    &CLSID_CWMAudioAEC_,           &IID_IMediaObject_,           &IID_IMFTransform_ },
        { "TTSEngineCom",            "msttsengine.dll", &CLSID_TTSEngineCom_,          &IID_ISpTTSEngine_,           &IID_ISpObjectWithToken_ },
        { "DsObjectPicker",          "objsel.dll",      &CLSID_DsObjectPicker_,        &IID_IDsObjectPicker_,        NULL },
        { "RealTimeStylus",          "rtscom.dll",      &CLSID_RealTimeStylus_,        &IID_IRealTimeStylus_,        NULL },
        { "UserIdentityManager",     "msident.dll",     &CLSID_UserIdentityManager_,   &IID_IUserIdentityManager_,   NULL },
        { "DisplaySpecifier",        "dsuiext.dll",     &CLSID_DisplaySpecifier_,      &IID_IDsDisplaySpecifier_,    NULL },
        { "MMCVersionInfo",          "mmcndmgr.dll",    &CLSID_MMCVersionInfo_,        &IID_IMMCVersionInfo_,        NULL },
        { "SpDataKey",               "sapi.dll",        &CLSID_SpDataKey_,             &IID_ISpDataKey_,             NULL },
        { "SpFileStream",            "sapi.dll",        &CLSID_SpFileStream_,          &IID_ISpStream_,              &IID_IDispatch },
        { "SpMMAudioEnum",           "sapi.dll",        &CLSID_SpMMAudioEnum_,         &IID_IEnumSpObjectTokens_,    NULL },
        { "SpMMAudioIn",             "sapi.dll",        &CLSID_SpMMAudioIn_,           &IID_ISpMMSysAudio_,          &IID_ISpObjectWithToken_ },
        { "SpMMAudioOut",            "sapi.dll",        &CLSID_SpMMAudioOut_,          &IID_ISpMMSysAudio_,          &IID_ISpObjectWithToken_ },
        { "SpObjectToken",           "sapi.dll",        &CLSID_SpObjectToken_,         &IID_ISpObjectToken_,         &IID_ISpDataKey_ },
        { "SpObjectTokenCategory",   "sapi.dll",        &CLSID_SpObjectTokenCategory_, &IID_ISpObjectTokenCategory_, &IID_ISpDataKey_ },
        { "SpObjectTokenEnum",       "sapi.dll",        &CLSID_SpObjectTokenEnum_,     &IID_IEnumSpObjectTokens_,    NULL },
        { "SpResourceManager",       "sapi.dll",        &CLSID_SpResourceManager_,     &IID_ISpResourceManager_,     &IID_IServiceProvider_ },
        { "SpSharedRecognizer",      "sapi.dll",        &CLSID_SpSharedRecognizer_,    &IID_ISpRecognizer_,          NULL },
        { "SpStream",                "sapi.dll",        &CLSID_SpStream_,              &IID_ISpStream_,              &IID_IStream },
        { "SpVoice",                 "sapi.dll",        &CLSID_SpVoice_,               &IID_ISpVoice_,               &IID_ISpeechVoice_ },
        { "D3DX8",                   "dx8vb.dll",       &CLSID_D3DX8_,                 &IID_ID3DX8_,                 NULL },
        { "DirectX8",                "dx8vb.dll",       &CLSID_DirectX8_,              &IID_IDirectX8_,              NULL },
    };
    const int n = (int)(sizeof(cases) / sizeof(cases[0]));
    CHECK(n == 46);

    typedef HRESULT (WINAPI *fn_gco)(REFCLSID, REFIID, void **);
    typedef HRESULT (WINAPI *fn_cu)(void);

    for (int i = 0; i < n; i++) {
        IUnknown *p = NULL;
        HRESULT hr = CoCreateInstance(cases[i].clsid, NULL, CLSCTX_INPROC_SERVER, cases[i].iid, (void **)&p);
        if (hr != S_OK || !p) {
            printf("FAIL create %s: hr=0x%08lx\n", cases[i].name, (unsigned long)hr);
            fails++;
            continue;
        }
        /* QI NULL -> E_POINTER */
        CHECK(IUnknown_QueryInterface(p, &IID_IUnknown, NULL) == E_POINTER);
        /* QI Bogus -> E_NOINTERFACE + *out = NULL */
        void *bogus = (void *)(uintptr_t)0x1234;
        CHECK(IUnknown_QueryInterface(p, &IID_Bogus_, &bogus) == E_NOINTERFACE);
        CHECK(bogus == NULL);

        /* Canonical IUnknown identity across tear-off alt_iid */
        IUnknown *u1 = NULL;
        CHECK(IUnknown_QueryInterface(p, &IID_IUnknown, (void **)&u1) == S_OK && u1 != NULL);
        if (cases[i].alt_iid) {
            IUnknown *alt = NULL;
            IUnknown *u2 = NULL;
            CHECK(IUnknown_QueryInterface(p, cases[i].alt_iid, (void **)&alt) == S_OK && alt != NULL);
            if (alt) {
                CHECK(IUnknown_QueryInterface(alt, &IID_IUnknown, (void **)&u2) == S_OK);
                CHECK(u2 == u1);
                if (u2) IUnknown_Release(u2);
                IUnknown_Release(alt);
            }
        }
        if (u1) IUnknown_Release(u1);
        IUnknown_Release(p);

        /* Per-DLL DllGetClassObject filtering */
        HMODULE mod = LoadLibraryA(cases[i].dll);
        CHECK(mod != NULL);
        if (mod) {
            fn_gco gco = (fn_gco)(void *)GetProcAddress(mod, "DllGetClassObject");
            fn_cu cu = (fn_cu)(void *)GetProcAddress(mod, "DllCanUnloadNow");
            CHECK(gco != NULL && cu != NULL);
            if (gco) {
                IClassFactory *cf = NULL;
                CHECK(gco(cases[i].clsid, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL);
                if (cf) IClassFactory_Release(cf);
                /* Foreign CLSID must be rejected with CLASS_E_CLASSNOTAVAILABLE */
                const GUID *foreign = (cases[i].clsid == &CLSID_DxDiagProvider_) ? &CLSID_MMCVersionInfo_ : &CLSID_DxDiagProvider_;
                IClassFactory *cf_bad = (IClassFactory *)(uintptr_t)0x1234;
                CHECK(gco(foreign, &IID_IClassFactory, (void **)&cf_bad) == CLASS_E_CLASSNOTAVAILABLE);
                CHECK(cf_bad == NULL);
                CHECK(gco(cases[i].clsid, &IID_IClassFactory, NULL) == E_POINTER);
            }
            if (cu) CHECK(cu() == S_FALSE);
        }
    }
}

static int has_ci_substr(const WCHAR *hay, const WCHAR *needle)
{
    if (!hay || !needle) return 0;
    size_t nlen = wcslen(needle);
    if (nlen == 0) return 1;
    for (size_t i = 0; hay[i]; i++) {
        size_t j = 0;
        for (; j < nlen && hay[i + j]; j++) {
            WCHAR a = hay[i + j], b = needle[j];
            if (a >= L'A' && a <= L'Z') a = (WCHAR)(a - L'A' + L'a');
            if (b >= L'A' && b <= L'Z') b = (WCHAR)(b - L'A' + L'a');
            if (a != b) break;
        }
        if (j == nlen) return 1;
    }
    return 0;
}

static void check_dxdiag_no_brand(T_IDxDiagContainer *c, const WCHAR *prop)
{
    VARIANT v;
    VariantInit(&v);
    CHECK(c->lpVtbl->GetProp(c, prop, &v) == S_OK && v.vt == VT_BSTR && v.bstrVal != NULL);
    if (v.vt == VT_BSTR && v.bstrVal) {
        CHECK(!has_ci_substr(v.bstrVal, L"titania"));
    }
    VariantClear(&v);
}

static void test_dxdiag(void)
{
    T_IDxDiagProvider *prov = NULL;
    CHECK(CoCreateInstance(&CLSID_DxDiagProvider_, NULL, CLSCTX_INPROC_SERVER, &IID_IDxDiagProvider_, (void **)&prov) == S_OK);
    if (!prov) return;

    /* Before Initialize -> CO_E_NOTINITIALIZED */
    T_IDxDiagContainer *root = NULL;
    CHECK(prov->lpVtbl->GetRootContainer(prov, &root) == (HRESULT)0x800401F0);

    /* Invalid params */
    CHECK(prov->lpVtbl->Initialize(prov, NULL) == E_POINTER);
    T_DXDIAG_INIT_PARAMS bad = { 4, 111, FALSE, NULL };
    CHECK(prov->lpVtbl->Initialize(prov, &bad) == E_INVALIDARG);

    /* Valid Initialize */
    T_DXDIAG_INIT_PARAMS init = { sizeof(init), 111, FALSE, NULL };
    CHECK(prov->lpVtbl->Initialize(prov, &init) == S_OK);
    CHECK(prov->lpVtbl->GetRootContainer(prov, &root) == S_OK && root != NULL);
    if (root) {
        DWORD cnt = 0;
        CHECK(root->lpVtbl->GetNumberOfChildContainers(root, &cnt) == S_OK && cnt >= 4);
        WCHAR tiny[3];
        CHECK(root->lpVtbl->EnumChildContainerNames(root, 0, tiny, 3) == (HRESULT)0x8007007A);
        WCHAR cname[128];
        CHECK(root->lpVtbl->EnumChildContainerNames(root, 0, cname, 128) == S_OK);
        CHECK(wcscmp(cname, L"DxDiag_SystemInfo") == 0);

        /* SystemInfo props */
        T_IDxDiagContainer *sys = NULL;
        CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_SystemInfo", &sys) == S_OK && sys != NULL);
        if (sys) {
            VARIANT v;
            VariantInit(&v);
            CHECK(sys->lpVtbl->GetProp(sys, L"dwDirectXVersionMajor", &v) == S_OK);
            CHECK(v.vt == VT_UI4 && v.ulVal == 12);
            VariantClear(&v);
            CHECK(sys->lpVtbl->GetProp(sys, L"dwOSMajorVersion", &v) == S_OK);
            CHECK(v.vt == VT_UI4 && v.ulVal == 10);
            VariantClear(&v);
            CHECK(sys->lpVtbl->GetProp(sys, L"ullPhysicalMemory", &v) == S_OK);
            CHECK(v.vt == VT_BSTR && v.bstrVal != NULL && wcslen(v.bstrVal) > 0);
            VariantClear(&v);
            /* H1: no "Titania" branding & szMachineNameEnglish matches GetComputerNameW */
            check_dxdiag_no_brand(sys, L"szSystemManufacturerEnglish");
            check_dxdiag_no_brand(sys, L"szSystemModelEnglish");
            check_dxdiag_no_brand(sys, L"szBIOSEnglish");
            check_dxdiag_no_brand(sys, L"szMachineNameEnglish");
            {
                WCHAR comp[256] = {0};
                DWORD clen = 256;
                if (GetComputerNameW(comp, &clen) && clen > 0) {
                    VariantInit(&v);
                    CHECK(sys->lpVtbl->GetProp(sys, L"szMachineNameEnglish", &v) == S_OK &&
                          v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, comp) == 0);
                    VariantClear(&v);
                }
            }
            CHECK(sys->lpVtbl->GetProp(sys, L"NoSuchProp", &v) == E_INVALIDARG);
            sys->lpVtbl->Release(sys);
        }

        /* Dotted path traversal into DisplayDevices.0 */
        T_IDxDiagContainer *gpu0 = NULL;
        CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_DisplayDevices.0", &gpu0) == S_OK && gpu0 != NULL);
        if (gpu0) {
            VARIANT v;
            VariantInit(&v);
            CHECK(gpu0->lpVtbl->GetProp(gpu0, L"dwWidth", &v) == S_OK && v.vt == VT_UI4 && v.ulVal == 1920);
            VariantClear(&v);
            check_dxdiag_no_brand(gpu0, L"szDescription");
            check_dxdiag_no_brand(gpu0, L"szManufacturer");
            check_dxdiag_no_brand(gpu0, L"szChipType");
            check_dxdiag_no_brand(gpu0, L"szDriverName");
            gpu0->lpVtbl->Release(gpu0);
        }

        /* DirectSound & DirectInput */
        T_IDxDiagContainer *snd0 = NULL;
        CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_DirectSound.DxDiag_SoundDevices.0", &snd0) == S_OK && snd0 != NULL);
        if (snd0) {
            check_dxdiag_no_brand(snd0, L"szDriverName");
            check_dxdiag_no_brand(snd0, L"szHardwareID");
            snd0->lpVtbl->Release(snd0);
        }
        T_IDxDiagContainer *di = NULL;
        CHECK(root->lpVtbl->GetChildContainer(root, L"DxDiag_DirectInput", &di) == S_OK && di != NULL);
        if (di) di->lpVtbl->Release(di);

        root->lpVtbl->Release(root);
    }
    prov->lpVtbl->Release(prov);
}

static void test_gameux(void)
{
    T_IGameExplorer *ge = NULL;
    CHECK(CoCreateInstance(&CLSID_GameExplorer_, NULL, CLSCTX_INPROC_SERVER, &IID_IGameExplorer_, (void **)&ge) == S_OK);
    if (ge) {
        GUID id;
        memset(&id, 0, sizeof(id));
        BSTR gdf = SysAllocString(L"C:\\Games\\TestGame\\game.exe");
        BSTR dir = SysAllocString(L"C:\\Games\\TestGame");
        CHECK(ge->lpVtbl->AddGame(ge, gdf, dir, 2 /* GIS_CURRENT_USER */, &id) == S_OK);
        CHECK(id.Data1 != 0);
        /* H1: no "TITA" ASCII signature in generated GUID */
        CHECK(!(id.Data4[3] == 0x54 && id.Data4[4] == 0x49 && id.Data4[5] == 0x54 && id.Data4[6] == 0x41));
        BOOL has = FALSE;
        CHECK(ge->lpVtbl->VerifyAccess(ge, gdf, &has) == S_OK && has == TRUE);
        CHECK(ge->lpVtbl->UpdateGame(ge, id) == S_OK);
        CHECK(ge->lpVtbl->RemoveGame(ge, id) == S_OK);
        CHECK(ge->lpVtbl->RemoveGame(ge, id) != S_OK);
        CHECK(ge->lpVtbl->VerifyAccess(ge, NULL, &has) == E_INVALIDARG);

        T_IGameExplorer2 *ge2 = NULL;
        CHECK(ge->lpVtbl->QueryInterface(ge, &IID_IGameExplorer2_, (void **)&ge2) == S_OK && ge2 != NULL);
        if (ge2) {
            CHECK(ge2->lpVtbl->InstallGame(ge2, L"C:\\Games\\G2\\g2.exe", L"C:\\Games\\G2", 3) == S_OK);
            has = FALSE;
            CHECK(ge2->lpVtbl->CheckAccess(ge2, L"C:\\Games\\G2\\g2.exe", &has) == S_OK && has == TRUE);
            CHECK(ge2->lpVtbl->UninstallGame(ge2, L"C:\\Games\\G2\\g2.exe") == S_OK);
            ge2->lpVtbl->Release(ge2);
        }
        SysFreeString(gdf);
        SysFreeString(dir);
        ge->lpVtbl->Release(ge);
    }

    T_IGameStatisticsMgr *mgr = NULL;
    CHECK(CoCreateInstance(&CLSID_GameStatistics_, NULL, CLSCTX_INPROC_SERVER, &IID_IGameStatisticsMgr_, (void **)&mgr) == S_OK);
    if (mgr) {
        T_IGameStatistics *st = NULL;
        DWORD open_res = 99;
        /* OPENONLY before creation -> error */
        CHECK(mgr->lpVtbl->GetGameStatistics(mgr, L"C:\\Games\\StatsTest.exe", 1, &open_res, &st) != S_OK);
        /* OPENORCREATE -> CREATED (0) */
        CHECK(mgr->lpVtbl->GetGameStatistics(mgr, L"C:\\Games\\StatsTest.exe", 0, &open_res, &st) == S_OK && st != NULL);
        CHECK(open_res == 0);
        if (st) {
            UINT maxlen = 0; WORD maxc = 0;
            CHECK(st->lpVtbl->GetMaxCategoryLength(st, &maxlen) == S_OK && maxlen == 60);
            CHECK(st->lpVtbl->GetMaxCategories(st, &maxc) == S_OK && maxc == 10);
            CHECK(st->lpVtbl->SetCategoryTitle(st, 0, L"Campaign") == S_OK);
            WCHAR *title = NULL;
            CHECK(st->lpVtbl->GetCategoryTitle(st, 0, &title) == S_OK && title != NULL && wcscmp(title, L"Campaign") == 0);
            if (title) CoTaskMemFree(title);
            CHECK(st->lpVtbl->SetStatistic(st, 0, 1, L"Score", L"9001") == S_OK);
            WCHAR *sn = NULL, *sv = NULL;
            CHECK(st->lpVtbl->GetStatistic(st, 0, 1, &sn, &sv) == S_OK);
            CHECK(sn && wcscmp(sn, L"Score") == 0 && sv && wcscmp(sv, L"9001") == 0);
            if (sn) CoTaskMemFree(sn);
            if (sv) CoTaskMemFree(sv);
            CHECK(st->lpVtbl->SetLastPlayedCategory(st, 2) == S_OK);
            UINT lp = 0;
            CHECK(st->lpVtbl->GetLastPlayedCategory(st, &lp) == S_OK && lp == 2);
            CHECK(st->lpVtbl->Save(st, TRUE) == S_OK);
            st->lpVtbl->Release(st);
        }
        /* Second open -> OPENED (1) */
        st = NULL; open_res = 99;
        CHECK(mgr->lpVtbl->GetGameStatistics(mgr, L"C:\\Games\\StatsTest.exe", 1, &open_res, &st) == S_OK && st != NULL);
        CHECK(open_res == 1);
        if (st) st->lpVtbl->Release(st);
        CHECK(mgr->lpVtbl->RemoveGameStatistics(mgr, L"C:\\Games\\StatsTest.exe") == S_OK);
        mgr->lpVtbl->Release(mgr);
    }
}

static void test_wuapi(void)
{
    T_ISystemInformation *si = NULL;
    CHECK(CoCreateInstance(&CLSID_SystemInformation_, NULL, CLSCTX_INPROC_SERVER, &IID_ISystemInformation_, (void **)&si) == S_OK);
    if (si) {
        VARIANT_BOOL rb = VARIANT_TRUE;
        CHECK(si->lpVtbl->get_RebootRequired(si, &rb) == S_OK && rb == VARIANT_FALSE);
        CHECK(si->lpVtbl->get_RebootRequired(si, NULL) == E_POINTER);
        si->lpVtbl->Release(si);
    }

    T_IWindowsUpdateAgentInfo *ai = NULL;
    CHECK(CoCreateInstance(&CLSID_WindowsUpdateAgentInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IWindowsUpdateAgentInfo_, (void **)&ai) == S_OK);
    if (ai) {
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"ApiMajorVersion");
        CHECK(ai->lpVtbl->GetInfo(ai, arg, &res) == S_OK && res.vt == VT_I4 && res.lVal == 2);
        VariantClear(&arg); VariantClear(&res);
        arg.vt = VT_BSTR; arg.bstrVal = SysAllocString(L"ProductVersionString");
        CHECK(ai->lpVtbl->GetInfo(ai, arg, &res) == S_OK && res.vt == VT_BSTR && wcslen(res.bstrVal) > 0);
        VariantClear(&arg); VariantClear(&res);
        ai->lpVtbl->Release(ai);
    }

    T_IUpdateSession *sess = NULL;
    CHECK(CoCreateInstance(&CLSID_UpdateSession_, NULL, CLSCTX_INPROC_SERVER, &IID_IUpdateSession_, (void **)&sess) == S_OK);
    if (sess) {
        BSTR app = SysAllocString(L"TitaniaTest");
        CHECK(sess->lpVtbl->put_ClientApplicationID(sess, app) == S_OK);
        BSTR got = NULL;
        CHECK(sess->lpVtbl->get_ClientApplicationID(sess, &got) == S_OK && got && wcscmp(got, L"TitaniaTest") == 0);
        SysFreeString(app); if (got) SysFreeString(got);
        IUnknown *srch = NULL, *dl = NULL, *inst = NULL;
        CHECK(sess->lpVtbl->CreateUpdateSearcher(sess, &srch) == S_OK && srch != NULL);
        CHECK(sess->lpVtbl->CreateUpdateDownloader(sess, &dl) == S_OK && dl != NULL);
        CHECK(sess->lpVtbl->CreateUpdateInstaller(sess, &inst) == S_OK && inst != NULL);
        if (srch) IUnknown_Release(srch);
        if (dl) IUnknown_Release(dl);
        if (inst) IUnknown_Release(inst);
        sess->lpVtbl->Release(sess);
    }
}

static void test_msado15(void)
{
    /* Stream binary + text round-trip */
    T_ADOStream *stm = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&stm) == S_OK);
    if (stm) {
        LONG state = -1;
        CHECK(stm->lpVtbl->get_State(stm, &state) == S_OK && state == 0);
        CHECK(stm->lpVtbl->put_Type(stm, 1 /* adTypeBinary */) == S_OK);
        VARIANT empty; VariantInit(&empty);
        CHECK(stm->lpVtbl->Open(stm, empty, 0, 0, NULL, NULL) == S_OK);
        CHECK(stm->lpVtbl->get_State(stm, &state) == S_OK && state == 1);

        SAFEARRAY *psa = SafeArrayCreateVector(VT_UI1, 0, 6);
        CHECK(psa != NULL);
        if (psa) {
            BYTE *p = NULL;
            CHECK(SafeArrayAccessData(psa, (void **)&p) == S_OK);
            memcpy(p, "Hello!", 6);
            SafeArrayUnaccessData(psa);
            VARIANT wb; VariantInit(&wb); wb.vt = VT_ARRAY | VT_UI1; wb.parray = psa;
            CHECK(stm->lpVtbl->Write(stm, wb) == S_OK);
            VariantClear(&wb);
        }
        LONG_PTR sz = 0, pos = 0;
        VARIANT_BOOL eos = VARIANT_FALSE;
        CHECK(stm->lpVtbl->get_Size(stm, &sz) == S_OK && sz == 6);
        CHECK(stm->lpVtbl->get_EOS(stm, &eos) == S_OK && eos == VARIANT_TRUE);
        CHECK(stm->lpVtbl->put_Position(stm, 0) == S_OK);
        CHECK(stm->lpVtbl->get_Position(stm, &pos) == S_OK && pos == 0);
        VARIANT rb; VariantInit(&rb);
        CHECK(stm->lpVtbl->Read(stm, -1, &rb) == S_OK && rb.vt == (VT_ARRAY | VT_UI1) && rb.parray != NULL);
        if (rb.vt == (VT_ARRAY | VT_UI1) && rb.parray) {
            BYTE *rp = NULL;
            CHECK(SafeArrayAccessData(rb.parray, (void **)&rp) == S_OK);
            CHECK(memcmp(rp, "Hello!", 6) == 0);
            SafeArrayUnaccessData(rb.parray);
        }
        VariantClear(&rb);
        CHECK(stm->lpVtbl->Close(stm) == S_OK);

        /* Text mode UTF-8 */
        CHECK(stm->lpVtbl->put_Type(stm, 2 /* adTypeText */) == S_OK);
        BSTR cs = SysAllocString(L"utf-8");
        CHECK(stm->lpVtbl->put_Charset(stm, cs) == S_OK);
        SysFreeString(cs);
        CHECK(stm->lpVtbl->Open(stm, empty, 0, 0, NULL, NULL) == S_OK);
        BSTR l1 = SysAllocString(L"Line1");
        BSTR l2 = SysAllocString(L"Line2");
        CHECK(stm->lpVtbl->WriteText(stm, l1, 1 /* adWriteLine */) == S_OK);
        CHECK(stm->lpVtbl->WriteText(stm, l2, 0) == S_OK);
        SysFreeString(l1); SysFreeString(l2);
        CHECK(stm->lpVtbl->put_Position(stm, 0) == S_OK);
        BSTR out1 = NULL, out2 = NULL;
        CHECK(stm->lpVtbl->ReadText(stm, -2 /* adReadLine */, &out1) == S_OK && out1 && wcscmp(out1, L"Line1") == 0);
        CHECK(stm->lpVtbl->ReadText(stm, -1 /* adReadAll */, &out2) == S_OK && out2 && wcscmp(out2, L"Line2") == 0);
        if (out1) SysFreeString(out1);
        if (out2) SysFreeString(out2);
        CHECK(stm->lpVtbl->Close(stm) == S_OK);
        stm->lpVtbl->Release(stm);
    }

    /* Connection */
    T_ADOConnection *conn = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOConnection_, NULL, CLSCTX_INPROC_SERVER, &IID__Connection_, (void **)&conn) == S_OK);
    if (conn) {
        LONG st = -1, tx = 0;
        CHECK(conn->lpVtbl->get_State(conn, &st) == S_OK && st == 0);
        BSTR ver = NULL;
        CHECK(conn->lpVtbl->get_Version(conn, &ver) == S_OK && ver && wcscmp(ver, L"6.1") == 0);
        if (ver) SysFreeString(ver);
        BSTR cstr = SysAllocString(L"Provider=MSDASQL;");
        CHECK(conn->lpVtbl->Open(conn, cstr, NULL, NULL, -1) == S_OK);
        SysFreeString(cstr);
        CHECK(conn->lpVtbl->get_State(conn, &st) == S_OK && st == 1);
        CHECK(conn->lpVtbl->BeginTrans(conn, &tx) == S_OK && tx == 1);
        CHECK(conn->lpVtbl->CommitTrans(conn) == S_OK);
        CHECK(conn->lpVtbl->Close(conn) == S_OK);
        CHECK(conn->lpVtbl->get_State(conn, &st) == S_OK && st == 0);
        conn->lpVtbl->Release(conn);
    }
}

static void test_misc_behaviors(void)
{
    /* MMCVersionInfo */
    T_IMMCVersionInfo *mmc = NULL;
    CHECK(CoCreateInstance(&CLSID_MMCVersionInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IMMCVersionInfo_, (void **)&mmc) == S_OK);
    if (mmc) {
        LONG maj = 0, min = -1;
        CHECK(mmc->lpVtbl->GetMMCVersion(mmc, &maj, &min) == S_OK && maj == 3 && min == 0);
        CHECK(mmc->lpVtbl->GetMMCVersion(mmc, NULL, &min) == E_POINTER);
        mmc->lpVtbl->Release(mmc);
    }

    /* SpDataKey (real Windows / Wine sapi/tests/token.c:48-58: E_HANDLE until ISpRegDataKey::SetKey) */
    static const GUID IID_ISpRegDataKey_490 = { 0x92a66e2b, 0xc830, 0x4149, { 0x83, 0xdf, 0x6f, 0xc2, 0xba, 0x1e, 0x7a, 0x5b } };
    typedef struct T_ISpRegDataKey490 T_ISpRegDataKey490;
    typedef struct {
        T_ISpDataKeyVtbl base;
        HRESULT (WINAPI *SetKey)(T_ISpRegDataKey490 *, HKEY, BOOL);
    } T_ISpRegDataKey490Vtbl;
    struct T_ISpRegDataKey490 { const T_ISpRegDataKey490Vtbl *lpVtbl; };
    T_ISpDataKey *dk = NULL;
    CHECK(CoCreateInstance(&CLSID_SpDataKey_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpDataKey_, (void **)&dk) == S_OK);
    if (dk) {
        CHECK(dk->lpVtbl->SetStringValue(dk, L"Name", L"TitaniaVoice") == E_HANDLE);
        T_ISpRegDataKey490 *rdk = NULL;
        HKEY hkey_dk = NULL;
        CHECK(dk->lpVtbl->QueryInterface(dk, &IID_ISpRegDataKey_490, (void **)&rdk) == S_OK && rdk != NULL);
        CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaTest490\\SpDataKey", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hkey_dk, NULL) == ERROR_SUCCESS);
        if (rdk && hkey_dk) {
            CHECK(rdk->lpVtbl->SetKey(rdk, hkey_dk, FALSE) == S_OK);
            CHECK(dk->lpVtbl->SetStringValue(dk, L"Name", L"TitaniaVoice") == S_OK);
            WCHAR *val = NULL;
            CHECK(dk->lpVtbl->GetStringValue(dk, L"Name", &val) == S_OK && val && wcscmp(val, L"TitaniaVoice") == 0);
            if (val) CoTaskMemFree(val);
            CHECK(dk->lpVtbl->SetDWORD(dk, L"Rate", 42) == S_OK);
            DWORD dw = 0;
            CHECK(dk->lpVtbl->GetDWORD(dk, L"Rate", &dw) == S_OK && dw == 42);
            T_ISpDataKey *sub = NULL;
            CHECK(dk->lpVtbl->CreateKey(dk, L"Attributes", &sub) == S_OK && sub != NULL);
            if (sub) {
                CHECK(sub->lpVtbl->SetStringValue(sub, L"Gender", L"Neutral") == S_OK);
                sub->lpVtbl->Release(sub);
            }
            rdk->lpVtbl->base.Release((T_ISpDataKey *)rdk);
        } else {
            if (rdk) rdk->lpVtbl->base.Release((T_ISpDataKey *)rdk);
            if (hkey_dk) RegCloseKey(hkey_dk);
        }
        dk->lpVtbl->Release(dk);
    }

    /* CWMAudioAEC (Win11 10.0.26100: 0 in, 1 out source DMO) & CColorControlDmo (1 in, 1 out) */
    T_IMediaObject *aec = NULL;
    CHECK(CoCreateInstance(&CLSID_CWMAudioAEC_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&aec) == S_OK);
    if (aec) {
        DWORD nin = 0, nout = 0;
        CHECK(aec->lpVtbl->GetStreamCount(aec, &nin, &nout) == S_OK && nin == 0 && nout == 1);
        aec->lpVtbl->Release(aec);
    }
    T_IMediaObject *ccd = NULL;
    CHECK(CoCreateInstance(&CLSID_CColorControlDmo_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&ccd) == S_OK);
    if (ccd) {
        DWORD nin = 0, nout = 0;
        CHECK(ccd->lpVtbl->GetStreamCount(ccd, &nin, &nout) == S_OK && nin == 1 && nout == 1);
        ccd->lpVtbl->Release(ccd);
    }
}

/* R2 regression test vtable helpers */
typedef struct T_ADOParameter T_ADOParameter;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOParameter *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOParameter *);
    ULONG   (WINAPI *Release)(T_ADOParameter *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOParameter *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOParameter *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOParameter *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOParameter *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Properties)(T_ADOParameter *, IUnknown **);
    HRESULT (WINAPI *get_Name)(T_ADOParameter *, BSTR *);
    HRESULT (WINAPI *put_Name)(T_ADOParameter *, BSTR);
    HRESULT (WINAPI *get_Value)(T_ADOParameter *, VARIANT *);
    HRESULT (WINAPI *put_Value)(T_ADOParameter *, VARIANT);
} T_ADOParameterVtbl;
struct T_ADOParameter { const T_ADOParameterVtbl *lpVtbl; };

typedef struct T_ADOCommand T_ADOCommand;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ADOCommand *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ADOCommand *);
    ULONG   (WINAPI *Release)(T_ADOCommand *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_ADOCommand *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_ADOCommand *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_ADOCommand *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_ADOCommand *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Properties)(T_ADOCommand *, IUnknown **);
    HRESULT (WINAPI *get_ActiveConnection)(T_ADOCommand *, T_ADOConnection **);
    HRESULT (WINAPI *putref_ActiveConnection)(T_ADOCommand *, T_ADOConnection *);
    HRESULT (WINAPI *put_ActiveConnection)(T_ADOCommand *, VARIANT);
    HRESULT (WINAPI *get_CommandText)(T_ADOCommand *, BSTR *);
    HRESULT (WINAPI *put_CommandText)(T_ADOCommand *, BSTR);
    HRESULT (WINAPI *get_CommandTimeout)(T_ADOCommand *, LONG *);
    HRESULT (WINAPI *put_CommandTimeout)(T_ADOCommand *, LONG);
    HRESULT (WINAPI *get_Prepared)(T_ADOCommand *, VARIANT_BOOL *);
    HRESULT (WINAPI *put_Prepared)(T_ADOCommand *, VARIANT_BOOL);
    HRESULT (WINAPI *Execute)(T_ADOCommand *, VARIANT *, VARIANT *, LONG, IUnknown **);
    HRESULT (WINAPI *CreateParameter)(T_ADOCommand *, BSTR, LONG, LONG, LONG_PTR, VARIANT, T_ADOParameter **);
} T_ADOCommandVtbl;
struct T_ADOCommand { const T_ADOCommandVtbl *lpVtbl; };

typedef struct T_IDataConvert T_IDataConvert;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDataConvert *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDataConvert *);
    ULONG   (WINAPI *Release)(T_IDataConvert *);
    HRESULT (WINAPI *DataConvert)(T_IDataConvert *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
    HRESULT (WINAPI *CanConvert)(T_IDataConvert *, WORD, WORD);
    HRESULT (WINAPI *GetConversionSize)(T_IDataConvert *, WORD, WORD, SIZE_T *, SIZE_T *, void *);
} T_IDataConvertVtbl;
struct T_IDataConvert { const T_IDataConvertVtbl *lpVtbl; };

typedef struct T_IDataSourceLocator T_IDataSourceLocator;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IDataSourceLocator *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IDataSourceLocator *);
    ULONG   (WINAPI *Release)(T_IDataSourceLocator *);
    HRESULT (WINAPI *GetTypeInfoCount)(T_IDataSourceLocator *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(T_IDataSourceLocator *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(T_IDataSourceLocator *, REFIID, WCHAR **, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(T_IDataSourceLocator *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_hWnd)(T_IDataSourceLocator *, LONG_PTR *);
    HRESULT (WINAPI *put_hWnd)(T_IDataSourceLocator *, LONG_PTR);
    HRESULT (WINAPI *PromptNew)(T_IDataSourceLocator *, IDispatch **);
    HRESULT (WINAPI *PromptEdit)(T_IDataSourceLocator *, IDispatch **, VARIANT_BOOL *);
} T_IDataSourceLocatorVtbl;
struct T_IDataSourceLocator { const T_IDataSourceLocatorVtbl *lpVtbl; };

typedef struct T_ISpObjectTokenCategory T_ISpObjectTokenCategory;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpObjectTokenCategory *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpObjectTokenCategory *);
    ULONG   (WINAPI *Release)(T_ISpObjectTokenCategory *);
    HRESULT (WINAPI *SetData)(T_ISpObjectTokenCategory *, const WCHAR *, ULONG, const BYTE *);
    HRESULT (WINAPI *GetData)(T_ISpObjectTokenCategory *, const WCHAR *, ULONG *, BYTE *);
    HRESULT (WINAPI *SetStringValue)(T_ISpObjectTokenCategory *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *GetStringValue)(T_ISpObjectTokenCategory *, const WCHAR *, WCHAR **);
    HRESULT (WINAPI *SetDWORD)(T_ISpObjectTokenCategory *, const WCHAR *, DWORD);
    HRESULT (WINAPI *GetDWORD)(T_ISpObjectTokenCategory *, const WCHAR *, DWORD *);
    HRESULT (WINAPI *OpenKey)(T_ISpObjectTokenCategory *, const WCHAR *, T_ISpDataKey **);
    HRESULT (WINAPI *CreateKey)(T_ISpObjectTokenCategory *, const WCHAR *, T_ISpDataKey **);
    HRESULT (WINAPI *DeleteKey)(T_ISpObjectTokenCategory *, const WCHAR *);
    HRESULT (WINAPI *DeleteValue)(T_ISpObjectTokenCategory *, const WCHAR *);
    HRESULT (WINAPI *EnumKeys)(T_ISpObjectTokenCategory *, ULONG, WCHAR **);
    HRESULT (WINAPI *EnumValues)(T_ISpObjectTokenCategory *, ULONG, WCHAR **);
    HRESULT (WINAPI *SetId)(T_ISpObjectTokenCategory *, const WCHAR *, BOOL);
    HRESULT (WINAPI *GetId)(T_ISpObjectTokenCategory *, WCHAR **);
    HRESULT (WINAPI *GetDataKey)(T_ISpObjectTokenCategory *, DWORD, T_ISpDataKey **);
} T_ISpObjectTokenCategoryVtbl;
struct T_ISpObjectTokenCategory { const T_ISpObjectTokenCategoryVtbl *lpVtbl; };

#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} T_WAVEFORMATEX;
#pragma pack(pop)

typedef struct T_ISpMMSysAudio T_ISpMMSysAudio;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_ISpMMSysAudio *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_ISpMMSysAudio *);
    ULONG   (WINAPI *Release)(T_ISpMMSysAudio *);
    HRESULT (WINAPI *Read)(T_ISpMMSysAudio *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(T_ISpMMSysAudio *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(T_ISpMMSysAudio *, LONGLONG, DWORD, ULONGLONG *);
    HRESULT (WINAPI *SetSize)(T_ISpMMSysAudio *, ULONGLONG);
    HRESULT (WINAPI *CopyTo)(T_ISpMMSysAudio *, void *, ULONGLONG, ULONGLONG *, ULONGLONG *);
    HRESULT (WINAPI *Commit)(T_ISpMMSysAudio *, DWORD);
    HRESULT (WINAPI *Revert)(T_ISpMMSysAudio *);
    HRESULT (WINAPI *LockRegion)(T_ISpMMSysAudio *, ULONGLONG, ULONGLONG, DWORD);
    HRESULT (WINAPI *UnlockRegion)(T_ISpMMSysAudio *, ULONGLONG, ULONGLONG, DWORD);
    HRESULT (WINAPI *Stat)(T_ISpMMSysAudio *, void *, DWORD);
    HRESULT (WINAPI *Clone)(T_ISpMMSysAudio *, void **);
    HRESULT (WINAPI *GetFormat)(T_ISpMMSysAudio *, GUID *, T_WAVEFORMATEX **);
    HRESULT (WINAPI *SetState)(T_ISpMMSysAudio *, DWORD, ULONGLONG);
    HRESULT (WINAPI *SetFormat)(T_ISpMMSysAudio *, REFGUID, const T_WAVEFORMATEX *);
} T_ISpMMSysAudioVtbl;
struct T_ISpMMSysAudio { const T_ISpMMSysAudioVtbl *lpVtbl; };

typedef struct T_IMediaBuffer T_IMediaBuffer;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaBuffer *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaBuffer *);
    ULONG   (WINAPI *Release)(T_IMediaBuffer *);
    HRESULT (WINAPI *SetLength)(T_IMediaBuffer *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(T_IMediaBuffer *, DWORD *);
    HRESULT (WINAPI *GetBufferAndLength)(T_IMediaBuffer *, BYTE **, DWORD *);
} T_IMediaBufferVtbl;
struct T_IMediaBuffer {
    const T_IMediaBufferVtbl *lpVtbl;
    BYTE *data;
    DWORD cap;
    DWORD len;
};

static HRESULT WINAPI tmb_qi(T_IMediaBuffer *self, REFIID iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI tmb_ar(T_IMediaBuffer *self) { (void)self; return 1; }
static ULONG   WINAPI tmb_rel(T_IMediaBuffer *self) { (void)self; return 1; }
static HRESULT WINAPI tmb_setlen(T_IMediaBuffer *self, DWORD l) { if (l > self->cap) return E_INVALIDARG; self->len = l; return S_OK; }
static HRESULT WINAPI tmb_getmax(T_IMediaBuffer *self, DWORD *p) { *p = self->cap; return S_OK; }
static HRESULT WINAPI tmb_getbuf(T_IMediaBuffer *self, BYTE **pp, DWORD *pl) { if (pp) *pp = self->data; if (pl) *pl = self->len; return S_OK; }
static const T_IMediaBufferVtbl g_tmb_vtbl = { tmb_qi, tmb_ar, tmb_rel, tmb_setlen, tmb_getmax, tmb_getbuf };

typedef struct {
    T_IMediaBuffer *pBuffer;
    DWORD dwStatus;
    LONGLONG rtTimestamp;
    LONGLONG rtTimelength;
} T_DMO_OUT_BUF;

typedef struct T_IMediaObjectFull T_IMediaObjectFull;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IMediaObjectFull *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IMediaObjectFull *);
    ULONG   (WINAPI *Release)(T_IMediaObjectFull *);
    HRESULT (WINAPI *GetStreamCount)(T_IMediaObjectFull *, DWORD *, DWORD *);
    void *pad[17];
    HRESULT (WINAPI *ProcessInput)(T_IMediaObjectFull *, DWORD, T_IMediaBuffer *, DWORD, LONGLONG, LONGLONG);
    HRESULT (WINAPI *ProcessOutput)(T_IMediaObjectFull *, DWORD, DWORD, T_DMO_OUT_BUF *, DWORD *);
} T_IMediaObjectFullVtbl;
struct T_IMediaObjectFull { const T_IMediaObjectFullVtbl *lpVtbl; };

static void test_r2_regressions(void)
{
    /* H2: cyclic VT_BYREF|VT_VARIANT and invalid VT_BYREF rejected; stack VT_BYREF deep-copied */
    T_IWindowsUpdateAgentInfo *ai = NULL;
    CHECK(CoCreateInstance(&CLSID_WindowsUpdateAgentInfo_, NULL, CLSCTX_INPROC_SERVER, &IID_IWindowsUpdateAgentInfo_, (void **)&ai) == S_OK);
    if (ai) {
        VARIANT cyc, res;
        VariantInit(&cyc); VariantInit(&res);
        cyc.vt = VT_BYREF | VT_VARIANT;
        cyc.pvarVal = &cyc;
        CHECK(ai->lpVtbl->GetInfo(ai, cyc, &res) < 0);

        VARIANT badbstr;
        VariantInit(&badbstr);
        badbstr.vt = VT_BYREF | VT_BSTR;
        badbstr.pbstrVal = (BSTR *)(uintptr_t)0x1234;
        CHECK(ai->lpVtbl->GetInfo(ai, badbstr, &res) < 0);

        BSTR okb = SysAllocString(L"ApiMajorVersion");
        VARIANT goodref;
        VariantInit(&goodref);
        goodref.vt = VT_BYREF | VT_BSTR;
        goodref.pbstrVal = &okb;
        CHECK(ai->lpVtbl->GetInfo(ai, goodref, &res) == S_OK && res.vt == VT_I4 && res.lVal == 2);
        VariantClear(&res);
        SysFreeString(okb);
        ai->lpVtbl->Release(ai);
    }

    T_ADOParameter *param = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOParameter_, NULL, CLSCTX_INPROC_SERVER, &IID__Parameter_, (void **)&param) == S_OK);
    if (param) {
        LONG stack_val = 12345;
        VARIANT byref_i4, outv;
        VariantInit(&byref_i4); VariantInit(&outv);
        byref_i4.vt = VT_BYREF | VT_I4;
        byref_i4.plVal = &stack_val;
        CHECK(param->lpVtbl->put_Value(param, byref_i4) == S_OK);
        stack_val = 99999; /* Mutating caller stack must NOT alter stored owned value */
        CHECK(param->lpVtbl->get_Value(param, &outv) == S_OK && outv.vt == VT_I4 && outv.lVal == 12345);
        VariantClear(&outv);

        VARIANT badref;
        VariantInit(&badref);
        badref.vt = VT_BYREF | VT_I4;
        badref.plVal = (LONG *)(uintptr_t)0x1234;
        CHECK(param->lpVtbl->put_Value(param, badref) < 0);
        param->lpVtbl->Release(param);
    }

    /* H3: WAVEFORMATEX with cbSize > 0 preserved without heap over-read */
    T_ISpMMSysAudio *aud = NULL;
    CHECK(CoCreateInstance(&CLSID_SpMMAudioOut_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpMMSysAudio_, (void **)&aud) == S_OK);
    if (aud) {
        struct {
            T_WAVEFORMATEX wfx;
            BYTE extra[22];
        } ext;
        memset(&ext, 0, sizeof(ext));
        ext.wfx.wFormatTag = 0xFFFE;
        ext.wfx.nChannels = 2;
        ext.wfx.nSamplesPerSec = 48000;
        ext.wfx.wBitsPerSample = 16;
        ext.wfx.nBlockAlign = 4;
        ext.wfx.nAvgBytesPerSec = 192000;
        ext.wfx.cbSize = 22;
        for (int i = 0; i < 22; i++) ext.extra[i] = (BYTE)(0xA0 + i);
        GUID fmt_id = { 0xC31ADBAE, 0x527F, 0x4FF5, { 0xA2, 0x30, 0xF6, 0x2B, 0xB6, 0x1F, 0xF7, 0x0C } };
        CHECK(aud->lpVtbl->SetFormat(aud, &fmt_id, &ext.wfx) == S_OK);
        GUID got_id = {0};
        T_WAVEFORMATEX *got_wfx = NULL;
        CHECK(aud->lpVtbl->GetFormat(aud, &got_id, &got_wfx) == S_OK && got_wfx != NULL);
        if (got_wfx) {
            CHECK(got_wfx->cbSize == 22);
            CHECK(memcmp((BYTE *)(got_wfx + 1), ext.extra, 22) == 0);
            CoTaskMemFree(got_wfx);
        }
        /* M5: unwritable optional out-pointer returns STG_E_INVALIDPOINTER */
        CHECK(aud->lpVtbl->Read(aud, NULL, 0, (ULONG *)(uintptr_t)0x1234) == (HRESULT)0x80030009);
        aud->lpVtbl->Release(aud);
    }

    /* H4 + M3 + L1: DMO ProcessInput/ProcessOutput buffer validation & no sample drop on small buffer */
    T_IMediaObjectFull *dmo = NULL;
    CHECK(CoCreateInstance(&CLSID_CColorControlDmo_, NULL, CLSCTX_INPROC_SERVER, &IID_IMediaObject_, (void **)&dmo) == S_OK);
    if (dmo) {
        BYTE in_bytes[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
        T_IMediaBuffer in_buf = { &g_tmb_vtbl, in_bytes, 8, 8 };
        T_IMediaBuffer zero_buf = { &g_tmb_vtbl, NULL, 0, 0 };
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, (T_IMediaBuffer *)(uintptr_t)0x1234, 0, 0, 0) == E_POINTER);
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &zero_buf, 0, 0, 0) == S_OK);
        T_DMO_OUT_BUF ob;
        memset(&ob, 0, sizeof(ob));
        DWORD st = 0;
        /* Discard zero-length sample */
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 1, 1, &ob, &st) == S_OK);

        /* Enqueue 8-byte sample */
        CHECK(dmo->lpVtbl->ProcessInput(dmo, 0, &in_buf, 0, 100, 200) == S_OK);
        /* Invalid pBuffer -> E_POINTER, sample must NOT be dropped */
        ob.pBuffer = (T_IMediaBuffer *)(uintptr_t)0x1234;
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &ob, &st) == E_POINTER);
        /* Too-small output buffer -> error, sample must NOT be dropped */
        BYTE small_bytes[4] = {0};
        T_IMediaBuffer small_buf = { &g_tmb_vtbl, small_bytes, 4, 0 };
        ob.pBuffer = &small_buf;
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &ob, &st) < 0);
        /* Sufficient output buffer -> succeeds and receives original 8 bytes */
        BYTE ok_bytes[8] = {0};
        T_IMediaBuffer ok_buf = { &g_tmb_vtbl, ok_bytes, 8, 0 };
        ob.pBuffer = &ok_buf;
        CHECK(dmo->lpVtbl->ProcessOutput(dmo, 0, 1, &ob, &st) == S_OK);
        CHECK(ok_buf.len == 8 && memcmp(ok_bytes, in_bytes, 8) == 0);
        dmo->lpVtbl->Release(dmo);
    }

    /* M1: ADOStream CopyTo slices UTF-16LE text by characters and doesn't advance pos on bad dest */
    T_ADOStream *src = NULL, *dst = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&src) == S_OK);
    CHECK(CoCreateInstance(&CLSID_ADOStream_, NULL, CLSCTX_INPROC_SERVER, &IID__Stream_, (void **)&dst) == S_OK);
    if (src && dst) {
        VARIANT empty; VariantInit(&empty);
        BSTR utf16 = SysAllocString(L"unicode");
        CHECK(src->lpVtbl->put_Type(src, 2) == S_OK);
        CHECK(src->lpVtbl->put_Charset(src, utf16) == S_OK);
        CHECK(dst->lpVtbl->put_Type(dst, 2) == S_OK);
        CHECK(dst->lpVtbl->put_Charset(dst, utf16) == S_OK);
        SysFreeString(utf16);
        CHECK(src->lpVtbl->Open(src, empty, 0, 0, NULL, NULL) == S_OK);
        CHECK(dst->lpVtbl->Open(dst, empty, 0, 0, NULL, NULL) == S_OK);
        BSTR txt = SysAllocString(L"ABCDE");
        CHECK(src->lpVtbl->WriteText(src, txt, 0) == S_OK);
        SysFreeString(txt);
        CHECK(src->lpVtbl->put_Position(src, 0) == S_OK);
        /* Bad dest must fail and NOT advance Position */
        CHECK(src->lpVtbl->CopyTo(src, (T_ADOStream *)(uintptr_t)0x1234, 3) < 0);
        LONG_PTR pos = -1;
        CHECK(src->lpVtbl->get_Position(src, &pos) == S_OK && pos == 0);
        /* Copy 3 characters -> 2-byte UTF-16LE BOM + 6 UTF-16LE bytes ("ABC"), pos becomes 8 */
        CHECK(src->lpVtbl->CopyTo(src, dst, 3) == S_OK);
        CHECK(src->lpVtbl->get_Position(src, &pos) == S_OK && pos == 8);
        CHECK(dst->lpVtbl->put_Position(dst, 0) == S_OK);
        BSTR got = NULL;
        CHECK(dst->lpVtbl->ReadText(dst, -1, &got) == S_OK && got && wcscmp(got, L"ABC") == 0);
        if (got) SysFreeString(got);
        src->lpVtbl->Release(src);
        dst->lpVtbl->Release(dst);
    }

    /* M2: DataConvert truncation NUL-terminates within cbDstMaxLength & CanConvert matches DataConvert */
    T_IDataConvert *dc = NULL;
    CHECK(CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIB_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_, (void **)&dc) == S_OK);
    if (dc) {
        CHECK(dc->lpVtbl->CanConvert(dc, 129, 129) == S_OK);
        CHECK(dc->lpVtbl->CanConvert(dc, 3, 130) == S_OK);
        char sbuf[10] = "ABCDEFGHI";
        char dbuf[4] = { 0x55, 0x55, 0x55, 0x55 };
        SIZE_T dlen = 0;
        DWORD dstat = 0;
        HRESULT hr = dc->lpVtbl->DataConvert(dc, 129, 129, 9, &dlen, sbuf, dbuf, 4, 0, &dstat, 0, 0, 0);
        CHECK(hr == S_OK && dlen == 9 && dstat == 4 && memcmp(dbuf, "ABC\0", 4) == 0);
        dc->lpVtbl->Release(dc);
    }

    /* M4: SpObjectTokenCategory::GetDataKey shares backing with category after SetId */
    T_ISpObjectTokenCategory *cat = NULL;
    CHECK(CoCreateInstance(&CLSID_SpObjectTokenCategory_, NULL, CLSCTX_INPROC_SERVER, &IID_ISpObjectTokenCategory_, (void **)&cat) == S_OK);
    if (cat) {
        CHECK(cat->lpVtbl->SetId(cat, L"HKEY_CURRENT_USER\\Software\\TitaniaTest490\\Cat", TRUE) == S_OK);
        CHECK(cat->lpVtbl->SetStringValue(cat, L"SharedKey", L"SharedVal") == S_OK);
        T_ISpDataKey *dk = NULL;
        CHECK(cat->lpVtbl->GetDataKey(cat, 0, &dk) == S_OK && dk != NULL);
        if (dk) {
            WCHAR *v = NULL;
            CHECK(dk->lpVtbl->GetStringValue(dk, L"SharedKey", &v) == S_OK && v && wcscmp(v, L"SharedVal") == 0);
            if (v) CoTaskMemFree(v);
            dk->lpVtbl->Release(dk);
        }
        cat->lpVtbl->Release(cat);
    }

    /* M5 + L4: DataLinks::PromptNew bad ptr -> E_POINTER; stub GetIDsOfNames sets ids[0] = -1 */
    T_IDataSourceLocator *dl = NULL;
    CHECK(CoCreateInstance(&CLSID_DataLinks_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataSourceLocator_, (void **)&dl) == S_OK);
    if (dl) {
        CHECK(dl->lpVtbl->PromptNew(dl, (IDispatch **)(uintptr_t)0x1234) == E_POINTER);
        WCHAR *nm = (WCHAR *)L"UnknownProp";
        DISPID id = 777;
        CHECK(dl->lpVtbl->GetIDsOfNames(dl, &IID_NULL, &nm, 1, 0, &id) == DISP_E_UNKNOWNNAME && id == -1);
        dl->lpVtbl->Release(dl);
    }

    /* M5 + M6 + L4: ADOCommand CreateParameter propagates bad value error; put_ActiveConnection(VT_EMPTY) clears */
    T_ADOCommand *cmd = NULL;
    CHECK(CoCreateInstance(&CLSID_ADOCommand_, NULL, CLSCTX_INPROC_SERVER, &IID__Command_, (void **)&cmd) == S_OK);
    if (cmd) {
        VARIANT badv; VariantInit(&badv);
        badv.vt = VT_BYREF | VT_I4;
        badv.plVal = (LONG *)(uintptr_t)0x1234;
        T_ADOParameter *p = (T_ADOParameter *)(uintptr_t)0x1;
        CHECK(cmd->lpVtbl->CreateParameter(cmd, NULL, 3, 1, 4, badv, &p) < 0 && p == NULL);

        T_ADOConnection *c = NULL;
        CHECK(CoCreateInstance(&CLSID_ADOConnection_, NULL, CLSCTX_INPROC_SERVER, &IID__Connection_, (void **)&c) == S_OK);
        if (c) {
            CHECK(cmd->lpVtbl->putref_ActiveConnection(cmd, c) == S_OK);
            VARIANT emp; VariantInit(&emp);
            CHECK(cmd->lpVtbl->put_ActiveConnection(cmd, emp) == S_OK);
            T_ADOConnection *gotc = (T_ADOConnection *)(uintptr_t)0x1;
            CHECK(cmd->lpVtbl->get_ActiveConnection(cmd, &gotc) == S_OK && gotc == NULL);
            /* L4 + M5: ADOConnection IDispatch Invoke Version + bad res pointer */
            WCHAR *vname = (WCHAR *)L"Version";
            DISPID vid = -1;
            CHECK(c->lpVtbl->GetIDsOfNames(c, &IID_NULL, &vname, 1, 0, &vid) == S_OK && vid != -1);
            DISPPARAMS dp; memset(&dp, 0, sizeof(dp));
            VARIANT vres; VariantInit(&vres);
            CHECK(c->lpVtbl->Invoke(c, vid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &vres, NULL, NULL) == S_OK &&
                  vres.vt == VT_BSTR && vres.bstrVal && wcscmp(vres.bstrVal, L"6.1") == 0);
            VariantClear(&vres);
            CHECK(c->lpVtbl->Invoke(c, vid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, (VARIANT *)(uintptr_t)0x1234, NULL, NULL) == E_POINTER);
            c->lpVtbl->Release(c);
        }
        cmd->lpVtbl->Release(cmd);
    }

    /* L4: SystemInformation IDispatch Invoke RebootRequired */
    T_ISystemInformation *si = NULL;
    CHECK(CoCreateInstance(&CLSID_SystemInformation_, NULL, CLSCTX_INPROC_SERVER, &IID_ISystemInformation_, (void **)&si) == S_OK);
    if (si) {
        WCHAR *rname = (WCHAR *)L"RebootRequired";
        DISPID rid = -1;
        CHECK(si->lpVtbl->GetIDsOfNames(si, &IID_NULL, &rname, 1, 0, &rid) == S_OK && rid != -1);
        DISPPARAMS dp; memset(&dp, 0, sizeof(dp));
        VARIANT vres; VariantInit(&vres);
        CHECK(si->lpVtbl->Invoke(si, rid, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp, &vres, NULL, NULL) == S_OK &&
              vres.vt == VT_BOOL && vres.boolVal == VARIANT_FALSE);
        VariantClear(&vres);
        si->lpVtbl->Release(si);
    }
}

int main(void)
{
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK);
    test_all_46_creation_and_dlls();
    test_dxdiag();
    test_gameux();
    test_wuapi();
    test_msado15();
    test_misc_behaviors();
    test_r2_regressions();
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\TitaniaTest490");
    CoUninitialize();

    if (fails == 0) {
        printf("P4_COM_CLASSES_490 OK\n");
        return 0;
    }
    printf("P4_COM_CLASSES_490 FAILED (%d failures)\n", fails);
    return 1;
}
