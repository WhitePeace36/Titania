/*
 * uia_com_ifaces.inc: Complete UI Automation COM provider & client interfaces
 * (uiautomationcore.idl + uiautomationclient.idl) and exact IIDs.
 *
 * Included inside `namespace tt_uia { ... }` in src/uiautomation.cpp so every
 * COM interface has external linkage (no anonymous-namespace IPA hazard).
 */

/* ---- Additional ABI structs ---- */

struct alignas(8) UiaPoint_ {
    double x;
    double y;
};
static_assert(sizeof(UiaPoint_) == 16, "UiaPoint size");

struct ExtendedProperty_ {
    BSTR PropertyName;
    BSTR PropertyValue;
};
static_assert(sizeof(ExtendedProperty_) == (TT_64 ? 16 : 8), "ExtendedProperty size");

struct UIAutomationParameter_ {
    int type;
    void *pData;
};
static_assert(sizeof(UIAutomationParameter_) == (TT_64 ? 16 : 8), "UIAutomationParameter size");

/* ---- Additional Provider & Core IIDs (uiautomationcore.idl) ---- */

TT_GUID(IID_IRawElementProviderSimple2_,             0xa0a839a9, 0x8da1, 0x4a82, 0x80, 0x6a, 0x8e, 0x0d, 0x44, 0xe7, 0x9f, 0x56);
TT_GUID(IID_IRawElementProviderSimple3_,             0xfcf5d820, 0xd7ec, 0x4613, 0xbd, 0xf6, 0x42, 0xa8, 0x4c, 0xe7, 0xda, 0xaf);
TT_GUID(IID_IAccessibleEx_,                          0xf8b80ada, 0x2c44, 0x48d0, 0x89, 0xbe, 0x5f, 0xf2, 0x3c, 0x9c, 0xd8, 0x75);
TT_GUID(IID_IRawElementProviderWindowlessSite_,      0x0a2a93cc, 0xbfad, 0x42ac, 0x9b, 0x2e, 0x09, 0x91, 0xfb, 0x0d, 0x3e, 0xa0);
TT_GUID(IID_IAccessibleHostingElementProviders_,     0x33ac331b, 0x943e, 0x4020, 0xb2, 0x95, 0xdb, 0x37, 0x78, 0x49, 0x74, 0xa3);
TT_GUID(IID_IRawElementProviderHostingAccessibles_,  0x24be0b07, 0xd37d, 0x487a, 0x98, 0xcf, 0xa1, 0x3e, 0xd4, 0x65, 0xe9, 0xb3);

TT_GUID(IID_IDockProvider_,                          0x159bc72c, 0x4ad3, 0x485e, 0x96, 0x37, 0xd7, 0x05, 0x2e, 0xdf, 0x01, 0x46);
TT_GUID(IID_IExpandCollapseProvider_,                0xd847d3a5, 0xcab0, 0x4a98, 0x8c, 0x32, 0xec, 0xb4, 0x5c, 0x59, 0xad, 0x24);
TT_GUID(IID_IGridProvider_,                          0xb17d6187, 0x0907, 0x464b, 0xa1, 0x68, 0x0e, 0xf1, 0x7a, 0x15, 0x72, 0xb1);
TT_GUID(IID_IGridItemProvider_,                      0xd02541f1, 0xfb81, 0x4d64, 0xae, 0x32, 0xf5, 0x20, 0xf8, 0xa6, 0xdb, 0xd1);
TT_GUID(IID_IInvokeProvider_,                        0x54fcb24b, 0xe18e, 0x47a2, 0xb4, 0xd3, 0xec, 0xcb, 0xe7, 0x75, 0x99, 0xa2);
TT_GUID(IID_IMultipleViewProvider_,                  0x6278cab1, 0xb556, 0x4a1a, 0xb4, 0xe0, 0x41, 0x8a, 0xcc, 0x52, 0x32, 0x01);
TT_GUID(IID_IRangeValueProvider_,                    0x36dc7aef, 0x33e6, 0x4691, 0xaf, 0xe1, 0x2b, 0xe7, 0x27, 0x4b, 0x3d, 0x33);
TT_GUID(IID_IScrollItemProvider_,                    0x2360c714, 0x4bf1, 0x4b26, 0xba, 0x65, 0x9b, 0x21, 0x31, 0x61, 0x27, 0xeb);
TT_GUID(IID_ISelectionProvider_,                     0xfb8b03af, 0x3bdf, 0x48d4, 0xbd, 0x36, 0x1a, 0x65, 0x79, 0x3b, 0xe1, 0x68);
TT_GUID(IID_ISelectionProvider2_,                    0x14f68475, 0xee1c, 0x44f6, 0xa8, 0x69, 0xd2, 0x39, 0x38, 0x1f, 0x0f, 0xe7);
TT_GUID(IID_IScrollProvider_,                        0xb38b8077, 0x1fc3, 0x42a5, 0x8c, 0xae, 0xd4, 0x0c, 0x22, 0x15, 0x05, 0x5a);
TT_GUID(IID_ISelectionItemProvider_,                 0x2acad808, 0xb2d4, 0x452d, 0xa4, 0x07, 0x91, 0xff, 0x1a, 0xd1, 0x67, 0xb2);
TT_GUID(IID_ISynchronizedInputProvider_,             0x29db1a06, 0x02ce, 0x4cf7, 0x9b, 0x42, 0x56, 0x5d, 0x4f, 0xab, 0x20, 0xee);
TT_GUID(IID_ITableProvider_,                         0x9c860395, 0x97b3, 0x490a, 0xb5, 0x2a, 0x85, 0x8c, 0xc2, 0x2a, 0xf1, 0x66);
TT_GUID(IID_ITableItemProvider_,                     0xb9734fa6, 0x771f, 0x4d78, 0x9c, 0x90, 0x25, 0x17, 0x99, 0x93, 0x49, 0xcd);
TT_GUID(IID_IToggleProvider_,                        0x56d00bd0, 0xc4f4, 0x433c, 0xa8, 0x36, 0x1a, 0x52, 0xa5, 0x7e, 0x08, 0x92);
TT_GUID(IID_ITransformProvider_,                     0x6829ddc4, 0x4f91, 0x4ffa, 0xb8, 0x6f, 0xbd, 0x3e, 0x29, 0x87, 0xcb, 0x4c);
TT_GUID(IID_IValueProvider_,                         0xc7935180, 0x6fb3, 0x4201, 0xb1, 0x74, 0x7d, 0xf7, 0x3a, 0xdb, 0xf6, 0x4a);
TT_GUID(IID_IWindowProvider_,                        0x987df77b, 0xdb06, 0x4d77, 0x8f, 0x8a, 0x86, 0xa9, 0xc3, 0xbb, 0x90, 0xb9);
TT_GUID(IID_IItemContainerProvider_,                 0xe747770b, 0x39ce, 0x4382, 0xab, 0x30, 0xd8, 0xfb, 0x3f, 0x33, 0x6f, 0x24);
TT_GUID(IID_IVirtualizedItemProvider_,               0xcb98b665, 0x2d35, 0x4fac, 0xad, 0x35, 0xf3, 0xc6, 0x0d, 0x0c, 0x0b, 0x8b);
TT_GUID(IID_IObjectModelProvider_,                   0x3ad86ebd, 0xf5ef, 0x483d, 0xbb, 0x18, 0xb1, 0x04, 0x2a, 0x47, 0x5d, 0x64);
TT_GUID(IID_IAnnotationProvider_,                    0xf95c7e80, 0xbd63, 0x4601, 0x97, 0x82, 0x44, 0x5e, 0xbf, 0xf0, 0x11, 0xfc);
TT_GUID(IID_IStylesProvider_,                        0x19b6b649, 0xf5d7, 0x4a6d, 0xbd, 0xcb, 0x12, 0x92, 0x52, 0xbe, 0x58, 0x8a);
TT_GUID(IID_ISpreadsheetProvider_,                   0x6f6b5d35, 0x5525, 0x4f80, 0xb7, 0x58, 0x85, 0x47, 0x38, 0x32, 0xff, 0xc7);
TT_GUID(IID_ISpreadsheetItemProvider_,               0xeaed4660, 0x7b3d, 0x4879, 0xa2, 0xe6, 0x36, 0x5c, 0xe6, 0x03, 0xf3, 0xd0);
TT_GUID(IID_ITransformProvider2_,                    0x4758742f, 0x7ac2, 0x460c, 0xbc, 0x48, 0x09, 0xfc, 0x09, 0x30, 0x8a, 0x93);
TT_GUID(IID_IDragProvider_,                          0x6aa7bbbb, 0x7ff9, 0x497d, 0x90, 0x4f, 0xd2, 0x0b, 0x89, 0x79, 0x29, 0xd8);
TT_GUID(IID_IDropTargetProvider_,                    0xbae82bfd, 0x358a, 0x481c, 0x85, 0xa0, 0xd8, 0xb4, 0xd9, 0x0a, 0x5d, 0x61);
TT_GUID(IID_ITextProvider_,                          0x3589c92c, 0x63f3, 0x4367, 0x99, 0xbb, 0xad, 0xa6, 0x53, 0xb7, 0x7c, 0xf2);
TT_GUID(IID_ITextProvider2_,                         0x0dc5e6ed, 0x3e16, 0x4bf1, 0x8f, 0x9a, 0xa9, 0x79, 0x87, 0x8b, 0xc1, 0x95);
TT_GUID(IID_ITextEditProvider_,                      0xea3605b4, 0x3a05, 0x400e, 0xb5, 0xf9, 0x4e, 0x91, 0xb4, 0x0f, 0x61, 0x76);
TT_GUID(IID_ITextRangeProvider_,                     0x5347ad7b, 0xc355, 0x46f8, 0xaf, 0xf5, 0x90, 0x90, 0x33, 0x58, 0x2f, 0x63);
TT_GUID(IID_ITextRangeProvider2_,                    0x9bbce42c, 0x1921, 0x4f18, 0x89, 0xca, 0xdb, 0xa1, 0x91, 0x0a, 0x03, 0x86);
TT_GUID(IID_ITextChildProvider_,                     0x4c2de2b9, 0xc88f, 0x4f88, 0xa1, 0x11, 0xf1, 0xd3, 0x36, 0xb7, 0xd1, 0xa9);
TT_GUID(IID_ICustomNavigationProvider_,              0x2062a28a, 0x8c07, 0x4b94, 0x8e, 0x12, 0x70, 0x37, 0xc6, 0x22, 0xae, 0xb8);

TT_GUID(IID_IUIAutomationPatternInstance_,           0xc03a7fe4, 0x9431, 0x409f, 0xbe, 0xd8, 0xae, 0x7c, 0x22, 0x99, 0xbc, 0x8d);
TT_GUID(IID_IUIAutomationPatternHandler_,            0xd97022f3, 0xa947, 0x465e, 0x8b, 0x2a, 0xac, 0x43, 0x15, 0xfa, 0x54, 0xe8);

/* ---- Additional Client Event Handler, Pattern, Element & Automation IIDs (uiautomationclient.idl) ---- */

TT_GUID(IID_IUIAutomationEventHandler_,                          0x146c3c17, 0xf12e, 0x4e22, 0x8c, 0x27, 0xf8, 0x94, 0xb9, 0xb7, 0x9c, 0x69);
TT_GUID(IID_IUIAutomationPropertyChangedEventHandler_,           0x40cd37d4, 0xc756, 0x4b0c, 0x8c, 0x6f, 0xbd, 0xdf, 0xee, 0xb1, 0x3b, 0x50);
TT_GUID(IID_IUIAutomationStructureChangedEventHandler_,          0xe81d1b4e, 0x11c5, 0x42f8, 0x97, 0x54, 0xe7, 0x03, 0x6c, 0x79, 0xf0, 0x54);
TT_GUID(IID_IUIAutomationFocusChangedEventHandler_,              0xc270f6b5, 0x5c69, 0x4290, 0x97, 0x45, 0x7a, 0x7f, 0x97, 0x16, 0x94, 0x68);
TT_GUID(IID_IUIAutomationTextEditTextChangedEventHandler_,       0x92faa680, 0xe704, 0x4156, 0x93, 0x1a, 0xe3, 0x2d, 0x5b, 0xb3, 0x8f, 0x3f);
TT_GUID(IID_IUIAutomationChangesEventHandler_,                   0x58edca55, 0x2c3e, 0x4980, 0xb1, 0xb9, 0x56, 0xc1, 0x7f, 0x27, 0xa2, 0xa0);
TT_GUID(IID_IUIAutomationNotificationEventHandler_,              0xc7cb2637, 0xe6c2, 0x4d0c, 0x85, 0xde, 0x49, 0x48, 0xc0, 0x21, 0x75, 0xc7);
TT_GUID(IID_IUIAutomationActiveTextPositionChangedEventHandler_, 0xf97933b0, 0x8dae, 0x4496, 0x89, 0x97, 0x5b, 0xa0, 0x15, 0xfe, 0x0d, 0x82);

TT_GUID(IID_IUIAutomationInvokePattern_,             0xfb377fbe, 0x8ea6, 0x46d5, 0x9c, 0x73, 0x64, 0x99, 0x64, 0x2d, 0x30, 0x59);
TT_GUID(IID_IUIAutomationDockPattern_,               0xfde5ef97, 0x1464, 0x48f6, 0x90, 0xbf, 0x43, 0xd0, 0x94, 0x8e, 0x86, 0xec);
TT_GUID(IID_IUIAutomationExpandCollapsePattern_,     0x619be086, 0x1f4e, 0x4ee4, 0xba, 0xfa, 0x21, 0x01, 0x28, 0x73, 0x87, 0x30);
TT_GUID(IID_IUIAutomationGridPattern_,               0x414c3cdc, 0x856b, 0x4f5b, 0x85, 0x38, 0x31, 0x31, 0xc6, 0x30, 0x25, 0x50);
TT_GUID(IID_IUIAutomationGridItemPattern_,           0x78f8ef57, 0x66c3, 0x4e09, 0xbd, 0x7c, 0xe7, 0x9b, 0x20, 0x04, 0x89, 0x4d);
TT_GUID(IID_IUIAutomationMultipleViewPattern_,       0x8d253c91, 0x1dc5, 0x4bb5, 0xb1, 0x8f, 0xad, 0xe1, 0x6f, 0xa4, 0x95, 0xe8);
TT_GUID(IID_IUIAutomationObjectModelPattern_,        0x71c284b3, 0xc14d, 0x4d14, 0x98, 0x1e, 0x19, 0x75, 0x1b, 0x0d, 0x75, 0x6d);
TT_GUID(IID_IUIAutomationRangeValuePattern_,         0x59213f4f, 0x7346, 0x49e5, 0xb1, 0x20, 0x80, 0x55, 0x59, 0x87, 0xa1, 0x48);
TT_GUID(IID_IUIAutomationScrollPattern_,             0x88f4d42a, 0xe881, 0x459d, 0xa7, 0x7c, 0x73, 0xbb, 0xbb, 0x7e, 0x02, 0xdc);
TT_GUID(IID_IUIAutomationScrollItemPattern_,         0xb488300f, 0xd015, 0x4f19, 0x9c, 0x29, 0xbb, 0x59, 0x5e, 0x36, 0x45, 0xef);
TT_GUID(IID_IUIAutomationSelectionPattern_,          0x5ed5202e, 0xb2ac, 0x47a6, 0xb6, 0x38, 0x4b, 0x0b, 0xf1, 0x40, 0xd7, 0x8e);
TT_GUID(IID_IUIAutomationSelectionItemPattern_,      0xa8efa66a, 0x0fda, 0x421a, 0x91, 0x94, 0x38, 0x02, 0x1f, 0x35, 0x78, 0xea);
TT_GUID(IID_IUIAutomationSynchronizedInputPattern_,  0x2233be0b, 0xafb7, 0x448b, 0x9f, 0xda, 0x3b, 0x37, 0x8a, 0xa5, 0xea, 0xe1);
TT_GUID(IID_IUIAutomationTablePattern_,              0x620e691c, 0xea96, 0x4710, 0xa8, 0x50, 0x75, 0x4b, 0x24, 0xce, 0x24, 0x17);
TT_GUID(IID_IUIAutomationTableItemPattern_,          0x0b964eb3, 0xef2e, 0x4464, 0x9c, 0x79, 0x61, 0xd6, 0x17, 0x37, 0xa2, 0x7e);
TT_GUID(IID_IUIAutomationTogglePattern_,             0x94cf8058, 0x9b8d, 0x4ab9, 0x8b, 0xfd, 0x4c, 0xd0, 0xa3, 0x3c, 0x8c, 0x70);
TT_GUID(IID_IUIAutomationTransformPattern_,          0xa9b55844, 0xa55d, 0x4ef0, 0x92, 0x6d, 0x56, 0x9c, 0x16, 0xff, 0x89, 0xbb);
TT_GUID(IID_IUIAutomationValuePattern_,              0xa94cd8b1, 0x0844, 0x4cd6, 0x9d, 0x2d, 0x64, 0x05, 0x37, 0xab, 0x39, 0xe9);
TT_GUID(IID_IUIAutomationWindowPattern_,             0x0faef453, 0x9208, 0x43ef, 0xbb, 0xb2, 0x3b, 0x48, 0x51, 0x77, 0x86, 0x4f);
TT_GUID(IID_IUIAutomationTextRange_,                 0xa543cc6a, 0xf4ae, 0x494b, 0x82, 0x39, 0xc8, 0x14, 0x48, 0x11, 0x87, 0xa8);
TT_GUID(IID_IUIAutomationTextRange2_,                0xbb9b40e0, 0x5e04, 0x46bd, 0x9b, 0xe0, 0x4b, 0x60, 0x1b, 0x9a, 0xfa, 0xd4);
TT_GUID(IID_IUIAutomationTextRangeArray_,            0xce4ae76a, 0xe717, 0x4c98, 0x81, 0xea, 0x47, 0x37, 0x1d, 0x02, 0x8e, 0xb6);
TT_GUID(IID_IUIAutomationTextPattern_,               0x32eba289, 0x3583, 0x42c9, 0x9c, 0x59, 0x3b, 0x6d, 0x9a, 0x1e, 0x9b, 0x6a);
TT_GUID(IID_IUIAutomationTextPattern2_,              0x506a921a, 0xfcc9, 0x409f, 0xb2, 0x3b, 0x37, 0xeb, 0x74, 0x10, 0x68, 0x72);
TT_GUID(IID_IUIAutomationTextEditPattern_,           0x17e21576, 0x996c, 0x4870, 0x99, 0xd9, 0xbf, 0xf3, 0x23, 0x38, 0x0c, 0x06);
TT_GUID(IID_IUIAutomationCustomNavigationPattern_,   0x01ea217a, 0x1766, 0x47ed, 0xa6, 0xcc, 0xac, 0xf4, 0x92, 0x85, 0x4b, 0x1f);
TT_GUID(IID_IUIAutomationLegacyIAccessiblePattern_,  0x828055ad, 0x355b, 0x4435, 0x86, 0xd5, 0x3b, 0x51, 0xc1, 0x4a, 0x9b, 0x1b);
TT_GUID(IID_IUIAutomationItemContainerPattern_,      0xc690fdb2, 0x27a8, 0x423c, 0x81, 0x2d, 0x42, 0x97, 0x73, 0xc9, 0x08, 0x4e);
TT_GUID(IID_IUIAutomationVirtualizedItemPattern_,    0x6ba3d7a6, 0x04cf, 0x4f11, 0x87, 0x93, 0xa8, 0xd1, 0xcd, 0xe9, 0x96, 0x9f);
TT_GUID(IID_IUIAutomationAnnotationPattern_,         0x9a175b21, 0x339e, 0x41b1, 0x8e, 0x8b, 0x62, 0x3f, 0x6b, 0x68, 0x10, 0x98);
TT_GUID(IID_IUIAutomationStylesPattern_,             0x85b5f0a2, 0xbd79, 0x484a, 0xad, 0x2b, 0x38, 0x8c, 0x98, 0x38, 0xd5, 0xfb);
TT_GUID(IID_IUIAutomationSpreadsheetPattern_,        0x7517a7c8, 0xfaae, 0x4de9, 0x9f, 0x08, 0x29, 0xb9, 0x1e, 0x85, 0x95, 0xc1);
TT_GUID(IID_IUIAutomationSpreadsheetItemPattern_,    0x7d4fb86c, 0x8d34, 0x40e1, 0x8e, 0x83, 0x62, 0xc1, 0x52, 0x04, 0xe3, 0x35);
TT_GUID(IID_IUIAutomationTransformPattern2_,         0x6d74d017, 0x6ecb, 0x4381, 0xb3, 0x8b, 0x3c, 0x17, 0xa4, 0x8f, 0xf1, 0xc2);
TT_GUID(IID_IUIAutomationTextChildPattern_,          0x6552b038, 0xae05, 0x40c8, 0xab, 0xfd, 0xaa, 0x08, 0x35, 0x2a, 0xab, 0x86);
TT_GUID(IID_IUIAutomationDragPattern_,               0x1dc7b570, 0x1f54, 0x4bad, 0xbc, 0xda, 0xd3, 0x6a, 0x72, 0x2f, 0xb7, 0xbd);
TT_GUID(IID_IUIAutomationDropTargetPattern_,         0x69a095f7, 0xeee4, 0x430e, 0xa4, 0x6b, 0xfb, 0x73, 0xb1, 0xae, 0x39, 0xa5);

TT_GUID(IID_IUIAutomationElement3_,                  0x8471df34, 0xaee0, 0x4a01, 0xa7, 0xde, 0x7d, 0xb9, 0xaf, 0x12, 0xc2, 0x96);
TT_GUID(IID_IUIAutomationElement4_,                  0x3b6e233c, 0x52fb, 0x4063, 0xa4, 0xc9, 0x77, 0xc0, 0x75, 0xc2, 0xa0, 0x6b);
TT_GUID(IID_IUIAutomationElement5_,                  0x98141c1d, 0x0d0e, 0x4175, 0xbb, 0xe2, 0x6b, 0xff, 0x45, 0x58, 0x42, 0xa7);
TT_GUID(IID_IUIAutomationElement6_,                  0x4780d450, 0x8bca, 0x4977, 0xaf, 0xa5, 0xa4, 0xa5, 0x17, 0xf5, 0x55, 0xe3);
TT_GUID(IID_IUIAutomationElement7_,                  0x204e8572, 0xcfc3, 0x4c11, 0xb0, 0xc8, 0x7d, 0xa7, 0x42, 0x07, 0x50, 0xb7);
TT_GUID(IID_IUIAutomationElement8_,                  0x8c60217d, 0x5411, 0x4cde, 0xbc, 0xc0, 0x1c, 0xed, 0xa2, 0x23, 0x83, 0x0c);
TT_GUID(IID_IUIAutomationElement9_,                  0x39325fac, 0x039d, 0x440e, 0xa3, 0xa3, 0x5e, 0xb8, 0x1a, 0x5c, 0xec, 0xc3);

TT_GUID(IID_IUIAutomationProxyFactory_,              0x85b94ecd, 0x849d, 0x42b6, 0xb9, 0x4d, 0xd6, 0xdb, 0x23, 0xfd, 0xf5, 0xa4);
TT_GUID(IID_IUIAutomationProxyFactoryEntry_,         0xd50e472e, 0xb64b, 0x490c, 0xbc, 0xa1, 0xd3, 0x06, 0x96, 0xf9, 0xf2, 0x89);
TT_GUID(IID_IUIAutomationProxyFactoryMapping_,       0x09e31e18, 0x872d, 0x4873, 0x93, 0xd1, 0x1e, 0x54, 0x1e, 0xc1, 0x33, 0xfd);
TT_GUID(IID_IUIAutomationEventHandlerGroup_,         0xc9ee12f2, 0xc13b, 0x4408, 0x99, 0x7c, 0x63, 0x99, 0x14, 0x37, 0x7f, 0x4e);

TT_GUID(IID_IUIAutomation3_,                         0x73d768da, 0x9b51, 0x4b89, 0x93, 0x6e, 0xc2, 0x09, 0x29, 0x09, 0x73, 0xe7);
TT_GUID(IID_IUIAutomation4_,                         0x1189c02a, 0x05f8, 0x4319, 0x8e, 0x21, 0xe8, 0x17, 0xe3, 0xdb, 0x28, 0x60);
TT_GUID(IID_IUIAutomation5_,                         0x25f700c8, 0xd816, 0x4057, 0xa9, 0xdc, 0x3c, 0xbd, 0xee, 0x77, 0xe2, 0x56);
TT_GUID(IID_IUIAutomation6_,                         0xaae072da, 0x29e3, 0x413d, 0x87, 0xa7, 0x19, 0x2d, 0xbf, 0x81, 0xed, 0x10);

/* ---- Additional Provider COM Interfaces (uiautomationcore.idl) ---- */

struct IRawElementProviderSimple2_ : IRawElementProviderSimple_ {
    virtual HRESULT WINAPI ShowContextMenu() = 0;
};

struct IRawElementProviderSimple3_ : IRawElementProviderSimple2_ {
    virtual HRESULT WINAPI GetMetadataValue(int targetId, int metadataId, VARIANT *returnVal) = 0;
};

struct IAccessibleEx_ : IUnknown {
    virtual HRESULT WINAPI GetObjectForChild(LONG idChild, IAccessibleEx_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetIAccessiblePair(IAccessible_uia_ **ppAcc, LONG *pidChild) = 0;
    virtual HRESULT WINAPI GetRuntimeId(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI ConvertReturnedElement(IRawElementProviderSimple_ *pIn, IAccessibleEx_ **ppRetValOut) = 0;
};

struct IRawElementProviderWindowlessSite_ : IUnknown {
    virtual HRESULT WINAPI GetAdjacentFragment(int direction, IRawElementProviderFragment_ **ppParent) = 0;
    virtual HRESULT WINAPI GetRuntimeIdPrefix(SAFEARRAY **pRetVal) = 0;
};

struct IAccessibleHostingElementProviders_ : IUnknown {
    virtual HRESULT WINAPI GetEmbeddedFragmentRoots(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetObjectIdForProvider(IRawElementProviderSimple_ *pProvider, LONG *pidObject) = 0;
};

struct IRawElementProviderHostingAccessibles_ : IUnknown {
    virtual HRESULT WINAPI GetEmbeddedAccessibles(SAFEARRAY **pRetVal) = 0;
};

struct IDockProvider_ : IUnknown {
    virtual HRESULT WINAPI SetDockPosition(int dockPosition) = 0;
    virtual HRESULT WINAPI get_DockPosition(int *pRetVal) = 0;
};

struct IExpandCollapseProvider_ : IUnknown {
    virtual HRESULT WINAPI Expand() = 0;
    virtual HRESULT WINAPI Collapse() = 0;
    virtual HRESULT WINAPI get_ExpandCollapseState(int *pRetVal) = 0;
};

struct IGridProvider_ : IUnknown {
    virtual HRESULT WINAPI GetItem(int row, int column, IRawElementProviderSimple_ **pRetVal) = 0;
    virtual HRESULT WINAPI get_RowCount(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_ColumnCount(int *pRetVal) = 0;
};

struct IGridItemProvider_ : IUnknown {
    virtual HRESULT WINAPI get_Row(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_Column(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_RowSpan(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_ColumnSpan(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_ContainingGrid(IRawElementProviderSimple_ **pRetVal) = 0;
};

struct IInvokeProvider_ : IUnknown {
    virtual HRESULT WINAPI Invoke() = 0;
};

struct IMultipleViewProvider_ : IUnknown {
    virtual HRESULT WINAPI GetViewName(int viewId, BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI SetCurrentView(int viewId) = 0;
    virtual HRESULT WINAPI get_CurrentView(int *pRetVal) = 0;
    virtual HRESULT WINAPI GetSupportedViews(SAFEARRAY **pRetVal) = 0;
};

struct IRangeValueProvider_ : IUnknown {
    virtual HRESULT WINAPI SetValue(double val) = 0;
    virtual HRESULT WINAPI get_Value(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_IsReadOnly(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_Maximum(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_Minimum(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_LargeChange(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_SmallChange(double *pRetVal) = 0;
};

struct IScrollItemProvider_ : IUnknown {
    virtual HRESULT WINAPI ScrollIntoView() = 0;
};

struct ISelectionProvider_ : IUnknown {
    virtual HRESULT WINAPI GetSelection(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI get_CanSelectMultiple(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_IsSelectionRequired(BOOL *pRetVal) = 0;
};

struct ISelectionProvider2_ : ISelectionProvider_ {
    virtual HRESULT WINAPI get_FirstSelectedItem(IRawElementProviderSimple_ **val) = 0;
    virtual HRESULT WINAPI get_LastSelectedItem(IRawElementProviderSimple_ **val) = 0;
    virtual HRESULT WINAPI get_CurrentSelectedItem(IRawElementProviderSimple_ **val) = 0;
    virtual HRESULT WINAPI get_ItemCount(int *val) = 0;
};

struct IScrollProvider_ : IUnknown {
    virtual HRESULT WINAPI Scroll(int horizontalAmount, int verticalAmount) = 0;
    virtual HRESULT WINAPI SetScrollPercent(double horizontalPercent, double verticalPercent) = 0;
    virtual HRESULT WINAPI get_HorizontalScrollPercent(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_VerticalScrollPercent(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_HorizontalViewSize(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_VerticalViewSize(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_HorizontallyScrollable(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_VerticallyScrollable(BOOL *pRetVal) = 0;
};

struct ISelectionItemProvider_ : IUnknown {
    virtual HRESULT WINAPI Select() = 0;
    virtual HRESULT WINAPI AddToSelection() = 0;
    virtual HRESULT WINAPI RemoveFromSelection() = 0;
    virtual HRESULT WINAPI get_IsSelected(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_SelectionContainer(IRawElementProviderSimple_ **pRetVal) = 0;
};

struct ISynchronizedInputProvider_ : IUnknown {
    virtual HRESULT WINAPI StartListening(int inputType) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};

struct ITableProvider_ : IUnknown {
    virtual HRESULT WINAPI GetRowHeaders(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetColumnHeaders(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI get_RowOrColumnMajor(int *pRetVal) = 0;
};

struct ITableItemProvider_ : IUnknown {
    virtual HRESULT WINAPI GetRowHeaderItems(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetColumnHeaderItems(SAFEARRAY **pRetVal) = 0;
};

struct IToggleProvider_ : IUnknown {
    virtual HRESULT WINAPI Toggle() = 0;
    virtual HRESULT WINAPI get_ToggleState(int *pRetVal) = 0;
};

struct ITransformProvider_ : IUnknown {
    virtual HRESULT WINAPI Move(double x, double y) = 0;
    virtual HRESULT WINAPI Resize(double width, double height) = 0;
    virtual HRESULT WINAPI Rotate(double degrees) = 0;
    virtual HRESULT WINAPI get_CanMove(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_CanResize(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_CanRotate(BOOL *pRetVal) = 0;
};

struct ITransformProvider2_ : ITransformProvider_ {
    virtual HRESULT WINAPI Zoom(double zoom) = 0;
    virtual HRESULT WINAPI get_CanZoom(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_ZoomLevel(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_ZoomMinimum(double *pRetVal) = 0;
    virtual HRESULT WINAPI get_ZoomMaximum(double *pRetVal) = 0;
    virtual HRESULT WINAPI ZoomByUnit(int zoomUnit) = 0;
};

struct IValueProvider_ : IUnknown {
    virtual HRESULT WINAPI SetValue(const WCHAR *val) = 0;
    virtual HRESULT WINAPI get_Value(BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI get_IsReadOnly(BOOL *pRetVal) = 0;
};

struct IWindowProvider_ : IUnknown {
    virtual HRESULT WINAPI SetVisualState(int state) = 0;
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI WaitForInputIdle(int milliseconds, BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_CanMaximize(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_CanMinimize(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_IsModal(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_WindowVisualState(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_WindowInteractionState(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_IsTopmost(BOOL *pRetVal) = 0;
};

struct IItemContainerProvider_ : IUnknown {
    virtual HRESULT WINAPI FindItemByProperty(IRawElementProviderSimple_ *pStartAfter, int propertyId,
                                              VARIANT value, IRawElementProviderSimple_ **pFound) = 0;
};

struct IVirtualizedItemProvider_ : IUnknown {
    virtual HRESULT WINAPI Realize() = 0;
};

struct IObjectModelProvider_ : IUnknown {
    virtual HRESULT WINAPI GetUnderlyingObjectModel(IUnknown **ppUnknown) = 0;
};

struct IAnnotationProvider_ : IUnknown {
    virtual HRESULT WINAPI get_AnnotationTypeId(int *retVal) = 0;
    virtual HRESULT WINAPI get_AnnotationTypeName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_Author(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_DateTime(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_Target(IRawElementProviderSimple_ **retVal) = 0;
};

struct IStylesProvider_ : IUnknown {
    virtual HRESULT WINAPI get_StyleId(int *retVal) = 0;
    virtual HRESULT WINAPI get_StyleName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_FillColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_FillPatternStyle(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_Shape(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_FillPatternColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_ExtendedProperties(BSTR *retVal) = 0;
};

struct ISpreadsheetProvider_ : IUnknown {
    virtual HRESULT WINAPI GetItemByName(const WCHAR *name, IRawElementProviderSimple_ **pRetVal) = 0;
};

struct ISpreadsheetItemProvider_ : IUnknown {
    virtual HRESULT WINAPI get_Formula(BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI GetAnnotationObjects(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetAnnotationTypes(SAFEARRAY **pRetVal) = 0;
};

struct IDragProvider_ : IUnknown {
    virtual HRESULT WINAPI get_IsGrabbed(BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI get_DropEffect(BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI get_DropEffects(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetGrabbedItems(SAFEARRAY **pRetVal) = 0;
};

struct IDropTargetProvider_ : IUnknown {
    virtual HRESULT WINAPI get_DropTargetEffect(BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI get_DropTargetEffects(SAFEARRAY **pRetVal) = 0;
};

struct ITextRangeProvider_ : IUnknown {
    virtual HRESULT WINAPI Clone(ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI Compare(ITextRangeProvider_ *range, BOOL *pRetVal) = 0;
    virtual HRESULT WINAPI CompareEndpoints(int endpoint, ITextRangeProvider_ *targetRange, int targetEndpoint, int *pRetVal) = 0;
    virtual HRESULT WINAPI ExpandToEnclosingUnit(int unit) = 0;
    virtual HRESULT WINAPI FindAttribute(int attributeId, VARIANT val, BOOL backward, ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI FindText(BSTR text, BOOL backward, BOOL ignoreCase, ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetAttributeValue(int attributeId, VARIANT *pRetVal) = 0;
    virtual HRESULT WINAPI GetBoundingRectangles(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetEnclosingElement(IRawElementProviderSimple_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetText(int maxLength, BSTR *pRetVal) = 0;
    virtual HRESULT WINAPI Move(int unit, int count, int *pRetVal) = 0;
    virtual HRESULT WINAPI MoveEndpointByUnit(int endpoint, int unit, int count, int *pRetVal) = 0;
    virtual HRESULT WINAPI MoveEndpointByRange(int endpoint, ITextRangeProvider_ *targetRange, int targetEndpoint) = 0;
    virtual HRESULT WINAPI Select() = 0;
    virtual HRESULT WINAPI AddToSelection() = 0;
    virtual HRESULT WINAPI RemoveFromSelection() = 0;
    virtual HRESULT WINAPI ScrollIntoView(BOOL alignToTop) = 0;
    virtual HRESULT WINAPI GetChildren(SAFEARRAY **pRetVal) = 0;
};

struct ITextRangeProvider2_ : ITextRangeProvider_ {
    virtual HRESULT WINAPI ShowContextMenu() = 0;
};

struct ITextProvider_ : IUnknown {
    virtual HRESULT WINAPI GetSelection(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI GetVisibleRanges(SAFEARRAY **pRetVal) = 0;
    virtual HRESULT WINAPI RangeFromChild(IRawElementProviderSimple_ *childElement, ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI RangeFromPoint(UiaPoint_ point, ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI get_DocumentRange(ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI get_SupportedTextSelection(int *pRetVal) = 0;
};

struct ITextProvider2_ : ITextProvider_ {
    virtual HRESULT WINAPI RangeFromAnnotation(IRawElementProviderSimple_ *annotationElement, ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetCaretRange(BOOL *isActive, ITextRangeProvider_ **pRetVal) = 0;
};

struct ITextEditProvider_ : ITextProvider_ {
    virtual HRESULT WINAPI GetActiveComposition(ITextRangeProvider_ **pRetVal) = 0;
    virtual HRESULT WINAPI GetConversionTarget(ITextRangeProvider_ **pRetVal) = 0;
};

struct ITextChildProvider_ : IUnknown {
    virtual HRESULT WINAPI get_TextContainer(IRawElementProviderSimple_ **pRetVal) = 0;
    virtual HRESULT WINAPI get_TextRange(ITextRangeProvider_ **pRetVal) = 0;
};

struct ICustomNavigationProvider_ : IUnknown {
    virtual HRESULT WINAPI Navigate(int direction, IRawElementProviderSimple_ **pRetVal) = 0;
};

struct IUIAutomationPatternInstance_ : IUnknown {
    virtual HRESULT WINAPI GetProperty(UINT index, BOOL cached, int type, void *pPtr) = 0;
    virtual HRESULT WINAPI CallMethod(UINT index, const UIAutomationParameter_ *pParams, UINT cParams) = 0;
};

struct IUIAutomationPatternHandler_ : IUnknown {
    virtual HRESULT WINAPI CreateClientWrapper(IUIAutomationPatternInstance_ *pPatternInstance, IUnknown **pClientWrapper) = 0;
    virtual HRESULT WINAPI Dispatch(IUnknown *pTarget, UINT index, const UIAutomationParameter_ *pParams, UINT cParams) = 0;
};

/* ---- Additional Client Event Handler Interfaces (uiautomationclient.idl) ---- */

struct IUIAutomationTextRange_;

struct IUIAutomationTextEditTextChangedEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleTextEditTextChangedEvent(IUIAutomationElement_ *sender, int textEditChangeType, SAFEARRAY *eventStrings) = 0;
};

struct IUIAutomationChangesEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleChangesEvent(IUIAutomationElement_ *sender, UiaChangeInfo_ *uiaChanges, int changesCount) = 0;
};

struct IUIAutomationNotificationEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleNotificationEvent(IUIAutomationElement_ *sender, int notificationKind,
                                                   int notificationProcessing, BSTR displayString, BSTR activityId) = 0;
};

struct IUIAutomationActiveTextPositionChangedEventHandler_ : IUnknown {
    virtual HRESULT WINAPI HandleActiveTextPositionChangedEvent(IUIAutomationElement_ *sender, IUIAutomationTextRange_ *range) = 0;
};

/* ---- Client Pattern & TextRange COM Interfaces (uiautomationclient.idl) ---- */

struct IUIAutomationInvokePattern_ : IUnknown {
    virtual HRESULT WINAPI Invoke() = 0;
};

struct IUIAutomationDockPattern_ : IUnknown {
    virtual HRESULT WINAPI SetDockPosition(int dockPos) = 0;
    virtual HRESULT WINAPI get_CurrentDockPosition(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedDockPosition(int *retVal) = 0;
};

struct IUIAutomationExpandCollapsePattern_ : IUnknown {
    virtual HRESULT WINAPI Expand() = 0;
    virtual HRESULT WINAPI Collapse() = 0;
    virtual HRESULT WINAPI get_CurrentExpandCollapseState(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedExpandCollapseState(int *retVal) = 0;
};

struct IUIAutomationGridPattern_ : IUnknown {
    virtual HRESULT WINAPI GetItem(int row, int column, IUIAutomationElement_ **element) = 0;
    virtual HRESULT WINAPI get_CurrentRowCount(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentColumnCount(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedRowCount(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedColumnCount(int *retVal) = 0;
};

struct IUIAutomationGridItemPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentContainingGrid(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentRow(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentColumn(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentRowSpan(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentColumnSpan(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedContainingGrid(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedRow(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedColumn(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedRowSpan(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedColumnSpan(int *retVal) = 0;
};

struct IUIAutomationMultipleViewPattern_ : IUnknown {
    virtual HRESULT WINAPI GetViewName(int view, BSTR *name) = 0;
    virtual HRESULT WINAPI SetCurrentView(int view) = 0;
    virtual HRESULT WINAPI get_CurrentCurrentView(int *retVal) = 0;
    virtual HRESULT WINAPI GetCurrentSupportedViews(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CachedCurrentView(int *retVal) = 0;
    virtual HRESULT WINAPI GetCachedSupportedViews(SAFEARRAY **retVal) = 0;
};

struct IUIAutomationObjectModelPattern_ : IUnknown {
    virtual HRESULT WINAPI GetUnderlyingObjectModel(IUnknown **retVal) = 0;
};

struct IUIAutomationRangeValuePattern_ : IUnknown {
    virtual HRESULT WINAPI SetValue(double val) = 0;
    virtual HRESULT WINAPI get_CurrentValue(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsReadOnly(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentMaximum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentMinimum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLargeChange(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentSmallChange(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedValue(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsReadOnly(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedMaximum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedMinimum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLargeChange(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedSmallChange(double *retVal) = 0;
};

struct IUIAutomationScrollPattern_ : IUnknown {
    virtual HRESULT WINAPI Scroll(int horizontalAmount, int verticalAmount) = 0;
    virtual HRESULT WINAPI SetScrollPercent(double horizontalPercent, double verticalPercent) = 0;
    virtual HRESULT WINAPI get_CurrentHorizontalScrollPercent(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentVerticalScrollPercent(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentHorizontalViewSize(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentVerticalViewSize(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentHorizontallyScrollable(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentVerticallyScrollable(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHorizontalScrollPercent(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedVerticalScrollPercent(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHorizontalViewSize(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedVerticalViewSize(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHorizontallyScrollable(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedVerticallyScrollable(BOOL *retVal) = 0;
};

struct IUIAutomationScrollItemPattern_ : IUnknown {
    virtual HRESULT WINAPI ScrollIntoView() = 0;
};

struct IUIAutomationSelectionPattern_ : IUnknown {
    virtual HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentCanSelectMultiple(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsSelectionRequired(BOOL *retVal) = 0;
    virtual HRESULT WINAPI GetCachedSelection(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanSelectMultiple(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsSelectionRequired(BOOL *retVal) = 0;
};

struct IUIAutomationSelectionItemPattern_ : IUnknown {
    virtual HRESULT WINAPI Select() = 0;
    virtual HRESULT WINAPI AddToSelection() = 0;
    virtual HRESULT WINAPI RemoveFromSelection() = 0;
    virtual HRESULT WINAPI get_CurrentIsSelected(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentSelectionContainer(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsSelected(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedSelectionContainer(IUIAutomationElement_ **retVal) = 0;
};

struct IUIAutomationSynchronizedInputPattern_ : IUnknown {
    virtual HRESULT WINAPI StartListening(int inputType) = 0;
    virtual HRESULT WINAPI Cancel() = 0;
};

struct IUIAutomationTablePattern_ : IUnknown {
    virtual HRESULT WINAPI GetCurrentRowHeaders(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCurrentColumnHeaders(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentRowOrColumnMajor(int *retVal) = 0;
    virtual HRESULT WINAPI GetCachedRowHeaders(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCachedColumnHeaders(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedRowOrColumnMajor(int *retVal) = 0;
};

struct IUIAutomationTableItemPattern_ : IUnknown {
    virtual HRESULT WINAPI GetCurrentRowHeaderItems(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCurrentColumnHeaderItems(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCachedRowHeaderItems(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCachedColumnHeaderItems(IUIAutomationElementArray_ **retVal) = 0;
};

struct IUIAutomationTogglePattern_ : IUnknown {
    virtual HRESULT WINAPI Toggle() = 0;
    virtual HRESULT WINAPI get_CurrentToggleState(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedToggleState(int *retVal) = 0;
};

struct IUIAutomationTransformPattern_ : IUnknown {
    virtual HRESULT WINAPI Move(double x, double y) = 0;
    virtual HRESULT WINAPI Resize(double width, double height) = 0;
    virtual HRESULT WINAPI Rotate(double degrees) = 0;
    virtual HRESULT WINAPI get_CurrentCanMove(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentCanResize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentCanRotate(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanMove(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanResize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanRotate(BOOL *retVal) = 0;
};

struct IUIAutomationTransformPattern2_ : IUIAutomationTransformPattern_ {
    virtual HRESULT WINAPI Zoom(double zoomValue) = 0;
    virtual HRESULT WINAPI ZoomByUnit(int zoomUnit) = 0;
    virtual HRESULT WINAPI get_CurrentCanZoom(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanZoom(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentZoomLevel(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedZoomLevel(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentZoomMinimum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedZoomMinimum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentZoomMaximum(double *retVal) = 0;
    virtual HRESULT WINAPI get_CachedZoomMaximum(double *retVal) = 0;
};

struct IUIAutomationValuePattern_ : IUnknown {
    virtual HRESULT WINAPI SetValue(BSTR val) = 0;
    virtual HRESULT WINAPI get_CurrentValue(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsReadOnly(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedValue(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsReadOnly(BOOL *retVal) = 0;
};

struct IUIAutomationWindowPattern_ : IUnknown {
    virtual HRESULT WINAPI Close() = 0;
    virtual HRESULT WINAPI WaitForInputIdle(int milliseconds, BOOL *success) = 0;
    virtual HRESULT WINAPI SetWindowVisualState(int state) = 0;
    virtual HRESULT WINAPI get_CurrentCanMaximize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentCanMinimize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsModal(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentIsTopmost(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentWindowVisualState(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentWindowInteractionState(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanMaximize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedCanMinimize(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsModal(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsTopmost(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedWindowVisualState(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedWindowInteractionState(int *retVal) = 0;
};

struct IUIAutomationTextRange_ : IUnknown {
    virtual HRESULT WINAPI Clone(IUIAutomationTextRange_ **clonedRange) = 0;
    virtual HRESULT WINAPI Compare(IUIAutomationTextRange_ *range, BOOL *areSame) = 0;
    virtual HRESULT WINAPI CompareEndpoints(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint, int *compValue) = 0;
    virtual HRESULT WINAPI ExpandToEnclosingUnit(int textUnit) = 0;
    virtual HRESULT WINAPI FindAttribute(int attr, VARIANT val, BOOL backward, IUIAutomationTextRange_ **found) = 0;
    virtual HRESULT WINAPI FindText(BSTR text, BOOL backward, BOOL ignoreCase, IUIAutomationTextRange_ **found) = 0;
    virtual HRESULT WINAPI GetAttributeValue(int attr, VARIANT *value) = 0;
    virtual HRESULT WINAPI GetBoundingRectangles(SAFEARRAY **boundingRects) = 0;
    virtual HRESULT WINAPI GetEnclosingElement(IUIAutomationElement_ **enclosingElement) = 0;
    virtual HRESULT WINAPI GetText(int maxLength, BSTR *text) = 0;
    virtual HRESULT WINAPI Move(int unit, int count, int *moved) = 0;
    virtual HRESULT WINAPI MoveEndpointByUnit(int endpoint, int unit, int count, int *moved) = 0;
    virtual HRESULT WINAPI MoveEndpointByRange(int srcEndPoint, IUIAutomationTextRange_ *range, int targetEndPoint) = 0;
    virtual HRESULT WINAPI Select() = 0;
    virtual HRESULT WINAPI AddToSelection() = 0;
    virtual HRESULT WINAPI RemoveFromSelection() = 0;
    virtual HRESULT WINAPI ScrollIntoView(BOOL alignToTop) = 0;
    virtual HRESULT WINAPI GetChildren(IUIAutomationElementArray_ **children) = 0;
};

struct IUIAutomationTextRange2_ : IUIAutomationTextRange_ {
    virtual HRESULT WINAPI ShowContextMenu() = 0;
};

struct IUIAutomationTextRangeArray_ : IUnknown {
    virtual HRESULT WINAPI get_Length(int *length) = 0;
    virtual HRESULT WINAPI GetElement(int index, IUIAutomationTextRange_ **element) = 0;
};

struct IUIAutomationTextPattern_ : IUnknown {
    virtual HRESULT WINAPI RangeFromPoint(POINT pt, IUIAutomationTextRange_ **range) = 0;
    virtual HRESULT WINAPI RangeFromChild(IUIAutomationElement_ *child, IUIAutomationTextRange_ **range) = 0;
    virtual HRESULT WINAPI GetSelection(IUIAutomationTextRangeArray_ **ranges) = 0;
    virtual HRESULT WINAPI GetVisibleRanges(IUIAutomationTextRangeArray_ **ranges) = 0;
    virtual HRESULT WINAPI get_DocumentRange(IUIAutomationTextRange_ **range) = 0;
    virtual HRESULT WINAPI get_SupportedTextSelection(int *supportedTextSelection) = 0;
};

struct IUIAutomationTextPattern2_ : IUIAutomationTextPattern_ {
    virtual HRESULT WINAPI RangeFromAnnotation(IUIAutomationElement_ *annotation, IUIAutomationTextRange_ **range) = 0;
    virtual HRESULT WINAPI GetCaretRange(BOOL *isActive, IUIAutomationTextRange_ **range) = 0;
};

struct IUIAutomationTextEditPattern_ : IUIAutomationTextPattern_ {
    virtual HRESULT WINAPI GetActiveComposition(IUIAutomationTextRange_ **range) = 0;
    virtual HRESULT WINAPI GetConversionTarget(IUIAutomationTextRange_ **range) = 0;
};

struct IUIAutomationCustomNavigationPattern_ : IUnknown {
    virtual HRESULT WINAPI Navigate(int direction, IUIAutomationElement_ **pRetVal) = 0;
};

struct IUIAutomationLegacyIAccessiblePattern_ : IUnknown {
    virtual HRESULT WINAPI Select(LONG flagsSelect) = 0;
    virtual HRESULT WINAPI DoDefaultAction() = 0;
    virtual HRESULT WINAPI SetValue(const WCHAR *szValue) = 0;
    virtual HRESULT WINAPI get_CurrentChildId(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_CurrentName(BSTR *pszName) = 0;
    virtual HRESULT WINAPI get_CurrentValue(BSTR *pszValue) = 0;
    virtual HRESULT WINAPI get_CurrentDescription(BSTR *pszDescription) = 0;
    virtual HRESULT WINAPI get_CurrentRole(DWORD *pdwRole) = 0;
    virtual HRESULT WINAPI get_CurrentState(DWORD *pdwState) = 0;
    virtual HRESULT WINAPI get_CurrentHelp(BSTR *pszHelp) = 0;
    virtual HRESULT WINAPI get_CurrentKeyboardShortcut(BSTR *pszKeyboardShortcut) = 0;
    virtual HRESULT WINAPI GetCurrentSelection(IUIAutomationElementArray_ **pvarSelectedChildren) = 0;
    virtual HRESULT WINAPI get_CurrentDefaultAction(BSTR *pszDefaultAction) = 0;
    virtual HRESULT WINAPI get_CachedChildId(int *pRetVal) = 0;
    virtual HRESULT WINAPI get_CachedName(BSTR *pszName) = 0;
    virtual HRESULT WINAPI get_CachedValue(BSTR *pszValue) = 0;
    virtual HRESULT WINAPI get_CachedDescription(BSTR *pszDescription) = 0;
    virtual HRESULT WINAPI get_CachedRole(DWORD *pdwRole) = 0;
    virtual HRESULT WINAPI get_CachedState(DWORD *pdwState) = 0;
    virtual HRESULT WINAPI get_CachedHelp(BSTR *pszHelp) = 0;
    virtual HRESULT WINAPI get_CachedKeyboardShortcut(BSTR *pszKeyboardShortcut) = 0;
    virtual HRESULT WINAPI GetCachedSelection(IUIAutomationElementArray_ **pvarSelectedChildren) = 0;
    virtual HRESULT WINAPI get_CachedDefaultAction(BSTR *pszDefaultAction) = 0;
    virtual HRESULT WINAPI GetIAccessible(IAccessible_uia_ **ppAccessible) = 0;
};

struct IUIAutomationItemContainerPattern_ : IUnknown {
    virtual HRESULT WINAPI FindItemByProperty(IUIAutomationElement_ *pStartAfter, int propertyId,
                                              VARIANT value, IUIAutomationElement_ **pFound) = 0;
};

struct IUIAutomationVirtualizedItemPattern_ : IUnknown {
    virtual HRESULT WINAPI Realize() = 0;
};

struct IUIAutomationAnnotationPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentAnnotationTypeId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAnnotationTypeName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAuthor(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentDateTime(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentTarget(IUIAutomationElement_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedAnnotationTypeId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAnnotationTypeName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAuthor(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedDateTime(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedTarget(IUIAutomationElement_ **retVal) = 0;
};

struct IUIAutomationStylesPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentStyleId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentStyleName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFillColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFillPatternStyle(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentShape(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentFillPatternColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentExtendedProperties(BSTR *retVal) = 0;
    virtual HRESULT WINAPI GetCurrentExtendedPropertiesAsArray(ExtendedProperty_ **propertyArray, int *propertyCount) = 0;
    virtual HRESULT WINAPI get_CachedStyleId(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedStyleName(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedFillColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedFillPatternStyle(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedShape(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedFillPatternColor(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedExtendedProperties(BSTR *retVal) = 0;
    virtual HRESULT WINAPI GetCachedExtendedPropertiesAsArray(ExtendedProperty_ **propertyArray, int *propertyCount) = 0;
};

struct IUIAutomationSpreadsheetPattern_ : IUnknown {
    virtual HRESULT WINAPI GetItemByName(BSTR name, IUIAutomationElement_ **element) = 0;
};

struct IUIAutomationSpreadsheetItemPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentFormula(BSTR *retVal) = 0;
    virtual HRESULT WINAPI GetCurrentAnnotationObjects(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCurrentAnnotationTypes(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CachedFormula(BSTR *retVal) = 0;
    virtual HRESULT WINAPI GetCachedAnnotationObjects(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCachedAnnotationTypes(SAFEARRAY **retVal) = 0;
};

struct IUIAutomationTextChildPattern_ : IUnknown {
    virtual HRESULT WINAPI get_TextContainer(IUIAutomationElement_ **container) = 0;
    virtual HRESULT WINAPI get_TextRange(IUIAutomationTextRange_ **range) = 0;
};

struct IUIAutomationDragPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentIsGrabbed(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsGrabbed(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentDropEffect(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedDropEffect(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentDropEffects(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CachedDropEffects(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI GetCurrentGrabbedItems(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI GetCachedGrabbedItems(IUIAutomationElementArray_ **retVal) = 0;
};

struct IUIAutomationDropTargetPattern_ : IUnknown {
    virtual HRESULT WINAPI get_CurrentDropTargetEffect(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedDropTargetEffect(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentDropTargetEffects(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CachedDropTargetEffects(SAFEARRAY **retVal) = 0;
};

/* ---- IUIAutomationElement3..9 Chain ---- */

struct IUIAutomationElement3_ : IUIAutomationElement2_ {
    virtual HRESULT WINAPI ShowContextMenu() = 0;
    virtual HRESULT WINAPI get_CurrentIsPeripheral(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsPeripheral(BOOL *retVal) = 0;
};

struct IUIAutomationElement4_ : IUIAutomationElement3_ {
    virtual HRESULT WINAPI get_CurrentPositionInSet(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentSizeOfSet(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLevel(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAnnotationTypes(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CurrentAnnotationObjects(IUIAutomationElementArray_ **retVal) = 0;
    virtual HRESULT WINAPI get_CachedPositionInSet(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedSizeOfSet(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLevel(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedAnnotationTypes(SAFEARRAY **retVal) = 0;
    virtual HRESULT WINAPI get_CachedAnnotationObjects(IUIAutomationElementArray_ **retVal) = 0;
};

struct IUIAutomationElement5_ : IUIAutomationElement4_ {
    virtual HRESULT WINAPI get_CurrentLandmarkType(int *retVal) = 0;
    virtual HRESULT WINAPI get_CurrentLocalizedLandmarkType(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLandmarkType(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedLocalizedLandmarkType(BSTR *retVal) = 0;
};

struct IUIAutomationElement6_ : IUIAutomationElement5_ {
    virtual HRESULT WINAPI get_CurrentFullDescription(BSTR *retVal) = 0;
    virtual HRESULT WINAPI get_CachedFullDescription(BSTR *retVal) = 0;
};

struct IUIAutomationElement7_ : IUIAutomationElement6_ {
    virtual HRESULT WINAPI FindFirstWithOptions(int scope, IUIAutomationCondition_ *condition, int traversalOptions,
                                                IUIAutomationElement_ *root, IUIAutomationElement_ **found) = 0;
    virtual HRESULT WINAPI FindAllWithOptions(int scope, IUIAutomationCondition_ *condition, int traversalOptions,
                                              IUIAutomationElement_ *root, IUIAutomationElementArray_ **found) = 0;
    virtual HRESULT WINAPI FindFirstWithOptionsBuildCache(int scope, IUIAutomationCondition_ *condition,
                                                          IUIAutomationCacheRequest_ *cacheRequest, int traversalOptions,
                                                          IUIAutomationElement_ *root, IUIAutomationElement_ **found) = 0;
    virtual HRESULT WINAPI FindAllWithOptionsBuildCache(int scope, IUIAutomationCondition_ *condition,
                                                        IUIAutomationCacheRequest_ *cacheRequest, int traversalOptions,
                                                        IUIAutomationElement_ *root, IUIAutomationElementArray_ **found) = 0;
    virtual HRESULT WINAPI GetCurrentMetadataValue(int targetId, int metadataId, VARIANT *returnVal) = 0;
};

struct IUIAutomationElement8_ : IUIAutomationElement7_ {
    virtual HRESULT WINAPI get_CurrentHeadingLevel(int *retVal) = 0;
    virtual HRESULT WINAPI get_CachedHeadingLevel(int *retVal) = 0;
};

struct IUIAutomationElement9_ : IUIAutomationElement8_ {
    virtual HRESULT WINAPI get_CurrentIsDialog(BOOL *retVal) = 0;
    virtual HRESULT WINAPI get_CachedIsDialog(BOOL *retVal) = 0;
};

/* ---- Proxy Factory & Event Handler Group Interfaces ---- */

struct IUIAutomationProxyFactory_ : IUnknown {
    virtual HRESULT WINAPI CreateProvider(void *hwnd, LONG idObject, LONG idChild, IRawElementProviderSimple_ **provider) = 0;
    virtual HRESULT WINAPI get_ProxyFactoryId(BSTR *factoryId) = 0;
};

struct IUIAutomationProxyFactoryEntry_ : IUnknown {
    virtual HRESULT WINAPI get_ProxyFactory(IUIAutomationProxyFactory_ **factory) = 0;
    virtual HRESULT WINAPI get_ClassName(BSTR *className) = 0;
    virtual HRESULT WINAPI get_ImageName(BSTR *imageName) = 0;
    virtual HRESULT WINAPI get_AllowSubstringMatch(BOOL *allowSubstringMatch) = 0;
    virtual HRESULT WINAPI get_CanCheckBaseClass(BOOL *canCheckBaseClass) = 0;
    virtual HRESULT WINAPI get_NeedsAdviseEvents(BOOL *adviseEvents) = 0;
    virtual HRESULT WINAPI put_ClassName(const WCHAR *className) = 0;
    virtual HRESULT WINAPI put_ImageName(const WCHAR *imageName) = 0;
    virtual HRESULT WINAPI put_AllowSubstringMatch(BOOL allowSubstringMatch) = 0;
    virtual HRESULT WINAPI put_CanCheckBaseClass(BOOL canCheckBaseClass) = 0;
    virtual HRESULT WINAPI put_NeedsAdviseEvents(BOOL adviseEvents) = 0;
    virtual HRESULT WINAPI SetWinEventsForAutomationEvent(int eventId, int propertyId, SAFEARRAY *winEvents) = 0;
    virtual HRESULT WINAPI GetWinEventsForAutomationEvent(int eventId, int propertyId, SAFEARRAY **winEvents) = 0;
};

struct IUIAutomationProxyFactoryMapping_ : IUnknown {
    virtual HRESULT WINAPI get_Count(UINT *count) = 0;
    virtual HRESULT WINAPI GetTable(SAFEARRAY **table) = 0;
    virtual HRESULT WINAPI GetEntry(UINT index, IUIAutomationProxyFactoryEntry_ **entry) = 0;
    virtual HRESULT WINAPI SetTable(SAFEARRAY *factoryList) = 0;
    virtual HRESULT WINAPI InsertEntries(UINT before, SAFEARRAY *factoryList) = 0;
    virtual HRESULT WINAPI InsertEntry(UINT before, IUIAutomationProxyFactoryEntry_ *factory) = 0;
    virtual HRESULT WINAPI RemoveEntry(UINT index) = 0;
    virtual HRESULT WINAPI ClearTable() = 0;
    virtual HRESULT WINAPI RestoreDefaultTable() = 0;
};

struct IUIAutomationEventHandlerGroup_ : IUnknown {
    virtual HRESULT WINAPI AddActiveTextPositionChangedEventHandler(int scope, IUIAutomationCacheRequest_ *cacheRequest,
                                                                    IUIAutomationActiveTextPositionChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddAutomationEventHandler(int eventId, int scope, IUIAutomationCacheRequest_ *cacheRequest,
                                                     IUIAutomationEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddChangesEventHandler(int scope, int *changeTypes, int changesCount,
                                                  IUIAutomationCacheRequest_ *cacheRequest,
                                                  IUIAutomationChangesEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddNotificationEventHandler(int scope, IUIAutomationCacheRequest_ *cacheRequest,
                                                       IUIAutomationNotificationEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddPropertyChangedEventHandler(int scope, IUIAutomationCacheRequest_ *cacheRequest,
                                                          IUIAutomationPropertyChangedEventHandler_ *handler,
                                                          int *propertyArray, int propertyCount) = 0;
    virtual HRESULT WINAPI AddStructureChangedEventHandler(int scope, IUIAutomationCacheRequest_ *cacheRequest,
                                                           IUIAutomationStructureChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI AddTextEditTextChangedEventHandler(int scope, int textEditChangeType,
                                                              IUIAutomationCacheRequest_ *cacheRequest,
                                                              IUIAutomationTextEditTextChangedEventHandler_ *handler) = 0;
};

/* ---- IUIAutomation3..6 Chain ---- */

struct IUIAutomation3_ : IUIAutomation2_ {
    virtual HRESULT WINAPI AddTextEditTextChangedEventHandler(IUIAutomationElement_ *element, int scope,
                                                              int textEditChangeType, IUIAutomationCacheRequest_ *cacheRequest,
                                                              IUIAutomationTextEditTextChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveTextEditTextChangedEventHandler(IUIAutomationElement_ *element,
                                                                 IUIAutomationTextEditTextChangedEventHandler_ *handler) = 0;
};

struct IUIAutomation4_ : IUIAutomation3_ {
    virtual HRESULT WINAPI AddChangesEventHandler(IUIAutomationElement_ *element, int scope, int *changeTypes,
                                                  int changesCount, IUIAutomationCacheRequest_ *pCacheRequest,
                                                  IUIAutomationChangesEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveChangesEventHandler(IUIAutomationElement_ *element,
                                                     IUIAutomationChangesEventHandler_ *handler) = 0;
};

struct IUIAutomation5_ : IUIAutomation4_ {
    virtual HRESULT WINAPI AddNotificationEventHandler(IUIAutomationElement_ *element, int scope,
                                                       IUIAutomationCacheRequest_ *cacheRequest,
                                                       IUIAutomationNotificationEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveNotificationEventHandler(IUIAutomationElement_ *element,
                                                          IUIAutomationNotificationEventHandler_ *handler) = 0;
};

struct IUIAutomation6_ : IUIAutomation5_ {
    virtual HRESULT WINAPI CreateEventHandlerGroup(IUIAutomationEventHandlerGroup_ **handlerGroup) = 0;
    virtual HRESULT WINAPI AddEventHandlerGroup(IUIAutomationElement_ *element, IUIAutomationEventHandlerGroup_ *handlerGroup) = 0;
    virtual HRESULT WINAPI RemoveEventHandlerGroup(IUIAutomationElement_ *element, IUIAutomationEventHandlerGroup_ *handlerGroup) = 0;
    virtual HRESULT WINAPI get_ConnectionRecoveryBehavior(int *connectionRecoveryBehaviorOptions) = 0;
    virtual HRESULT WINAPI put_ConnectionRecoveryBehavior(int connectionRecoveryBehaviorOptions) = 0;
    virtual HRESULT WINAPI get_CoalesceEvents(int *coalesceEventsOptions) = 0;
    virtual HRESULT WINAPI put_CoalesceEvents(int coalesceEventsOptions) = 0;
    virtual HRESULT WINAPI AddActiveTextPositionChangedEventHandler(IUIAutomationElement_ *element, int scope,
                                                                    IUIAutomationCacheRequest_ *cacheRequest,
                                                                    IUIAutomationActiveTextPositionChangedEventHandler_ *handler) = 0;
    virtual HRESULT WINAPI RemoveActiveTextPositionChangedEventHandler(IUIAutomationElement_ *element,
                                                                       IUIAutomationActiveTextPositionChangedEventHandler_ *handler) = 0;
};
