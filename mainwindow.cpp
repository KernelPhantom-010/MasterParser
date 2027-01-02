 #include <windows.h>
#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QFileDialog>
#include <QFile>
#include <iostream>
#include <QListView>
#include <QInputDialog>
#include <QLineEdit>
#include <ostream>
#include <fstream>
#include <QLayout>
#include <QLayoutItem>
#include <QPlainTextEdit>
#include <QListWidget>
#include <sstream>
#pragma comment(lib, "user32.lib")
bool recTableThere = false, isListView = false;
struct recTableInfos{
    ULONG sizeOfTable;
    DWORD numbersOfEntries;
};
std::vector<std::string> globalDllList;
std::vector<std::string> globalFunctionNamesList;
std::vector<uintptr_t> globalFunctionAddrList;
std::vector<std::string> globalTextSection;
std::vector<char*> globSectionList;
uintptr_t  imageBaseTemp = 0;
struct sectionInformacion{
    DWORD virtualAddr;
    DWORD virtualSize;
    DWORD rawOffset;
    DWORD rawSize;
    DWORD characteristics;
    bool readable;
    bool writable;
    bool executable;
};
sectionInformacion dotTextSection;
sectionInformacion rData;
sectionInformacion dotDataa;
sectionInformacion pdata;
sectionInformacion idata;
sectionInformacion Dotreloc;
QWidget* MainWindow::replaceContent(QWidget* newWidget)
{
    if (!m_contentWidget) {
        QWidget* page = ui->stackedWidget->widget(0);
        if (page && page->layout() && page->layout()->count() > 0)
            m_contentWidget = page->layout()->itemAt(0)->widget();
    }

    if (m_contentWidget) {
        QLayout* lay = m_contentWidget->parentWidget()->layout();
        QLayoutItem* it = lay->replaceWidget(m_contentWidget, newWidget);
        if (it) {
            it->widget()->deleteLater();
            delete it;
        }
    }

    m_contentWidget = newWidget;
    ui->result_box  = qobject_cast<QPlainTextEdit*>(newWidget);
    ui->stackedWidget->setCurrentIndex(0);
    return m_contentWidget;
}

BYTE* rvaToPtr(
    DWORD rva,
    BYTE* base,
    PIMAGE_NT_HEADERS64 ntHeaders
    ) {
    auto sections = IMAGE_FIRST_SECTION(ntHeaders);

    for (WORD i = 0;
         i < ntHeaders->FileHeader.NumberOfSections;
         i++)
    {
        DWORD sectionStart = sections[i].VirtualAddress;
        DWORD sectionSize = sections[i].SizeOfRawData;

        if (rva >= sectionStart &&
            rva < sectionStart + sectionSize)
        {
            DWORD offset = rva - sectionStart;

            return base + sections[i].PointerToRawData + offset;
        }
    }

    return nullptr;
}
MainWindow::MainWindow(QWidget *parent)
    : QMainWindow(parent)
    , ui(new Ui::MainWindow)
{
    ui->setupUi(this);
    ui->result_box->setObjectName("resultBox");
    ui->centralwidget->setStyleSheet("background-color: black;");

    connect(ui->folderwithinfos, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int column){
        QString id = item->data(0, Qt::UserRole).toString();
        //ASLR check here
        if (id == "ASLR"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]");
        }
        else if (id == "!ASLR"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> disabled]");
        }
        else if (id == "ASLR+RELOC_TABLE"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]\n[RELOC_TABLE -> enabled]");
        }
        //DEP/NEX check here
        else if (id == "nx_compat_guard_cf_dynamic_base_"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
            ui->result_box->appendPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
            ui->result_box->appendPlainText("[DYNAMIC_BASE -> enabled  ! Image is reloctable!]\n");
        }
        else if (id == "nx_compat_guard_cf_"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
            ui->result_box->appendPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
        }
        else if (id == "nx_compat_"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
        }
        else if (id == "guard_cf_"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
        }
        else if (id == "dynamic_base_"){
            auto* box = new QPlainTextEdit;
            box->setObjectName("resultBox");
            replaceContent(box);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled  ! Image is reloctable!]\n");
        }
        //Dlls here
        if (id == "dllsLoadedSuccessfully") {
            auto* listForDlls = new QListWidget;
            listForDlls->setObjectName("dllListView");
            replaceContent(listForDlls);

            if (globalDllList.empty()) return;
            listForDlls->setUpdatesEnabled(false);
            QStringList items;
            items.reserve((int)globalDllList.size());
            for (const auto& s : globalDllList) items << QString::fromStdString(s);
            listForDlls->addItems(items);
            listForDlls->setUpdatesEnabled(true);
        }
        else if (id == "functionsListedSuccessfully") {
            auto* listForFunctions = new QListWidget;
            listForFunctions->setObjectName("functionNamesList");
            replaceContent(listForFunctions);

            if (globalFunctionNamesList.empty()) return;

            listForFunctions->setUpdatesEnabled(false);
            size_t n = std::min(globalFunctionNamesList.size(), globalFunctionAddrList.size());
            for (size_t i = 0; i < n; ++i) {
                std::ostringstream oss;
                oss << globalFunctionNamesList[i]
                    << " --> 0x" << std::hex << std::uppercase
                    << globalFunctionAddrList[i];
                listForFunctions->addItem(QString::fromStdString(oss.str()));
            }
            listForFunctions->setUpdatesEnabled(true);
        }
        else if (id == "searchFunction") {
            if (globalFunctionNamesList.empty()) {
                ui->loggingBox->appendPlainText(
                    "[LOG] No functions loaded. Load a binary first.");
                return;
            }

            bool ok = false;
            QString query = QInputDialog::getText(
                this, "Search Function",
                "Function name (partial, case-insensitive):",
                QLineEdit::Normal, "", &ok);
            if (!ok || query.trimmed().isEmpty()) return;

            int foundIdx = -1;
            for (int i = 0; i < (int)globalFunctionNamesList.size(); ++i) {
                if (QString::fromStdString(globalFunctionNamesList[i])
                        .contains(query, Qt::CaseInsensitive)) {
                    foundIdx = i;
                    break;
                }
            }

            if (foundIdx < 0) {
                ui->loggingBox->appendPlainText(
                    QString("[LOG] Function '%1' not found.").arg(query));
                return;
            }

            QListWidget* fnList = ui->stackedWidget->findChild<QListWidget*>("functionNamesList");
            if (!fnList) {
                auto* newList = new QListWidget;
                newList->setObjectName("functionNamesList");
                replaceContent(newList);
                newList->setUpdatesEnabled(false);
                size_t n = std::min(globalFunctionNamesList.size(), globalFunctionAddrList.size());
                for (size_t i = 0; i < n; ++i) {
                    std::ostringstream so;
                    so << globalFunctionNamesList[i]
                       << " --> 0x" << std::hex << std::uppercase
                       << globalFunctionAddrList[i] << "  (VA of File -> " << imageBaseTemp << ")";
                    newList->addItem(QString::fromStdString(so.str()));
                }
                newList->setUpdatesEnabled(true);
                fnList = newList;
            } else {
                ui->stackedWidget->setCurrentIndex(0);
            }

            if (foundIdx < fnList->count()) {
                ui->loggingBox->appendPlainText(
                    QString("[LOG] Found at index %1: %2")
                        .arg(foundIdx).arg(fnList->item(foundIdx)->text()));
                fnList->setCurrentRow(foundIdx);
                fnList->scrollToItem(fnList->item(foundIdx),
                                     QAbstractItemView::PositionAtCenter);
            }
        }else if (id == ".textSection"){
            auto* listForFunctions = new QListWidget;
            listForFunctions->setObjectName("textSectionList");
            replaceContent(listForFunctions);

            if (globalTextSection.empty()) return;

            listForFunctions->setUpdatesEnabled(false);
            size_t n = std::min(globalTextSection.size(), globalTextSection.size());
            for (size_t i = 0; i < n; ++i) {
                std::ostringstream oss;
                oss << globalTextSection[i];
                listForFunctions->addItem(QString::fromStdString(oss.str()));
            }
            listForFunctions->setUpdatesEnabled(true);

            char buff[38000];
            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                dotTextSection.virtualAddr,
                dotTextSection.virtualSize,
                dotTextSection.rawOffset,
                dotTextSection.rawSize,
                dotTextSection.characteristics,
                dotTextSection.readable ? "YES" : "NO",
                dotTextSection.writable ? "YES" : "NO",
                dotTextSection.executable ? "YES" : "NO"
                );

            MessageBoxA(nullptr, buff, ".text Section Information", MB_OK);
        }else if (id == ".rDataSection"){
            char buff[38000];
            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                rData.virtualAddr,
                rData.virtualSize,
                rData.rawOffset,
                rData.rawSize,
                rData.characteristics,
                rData.readable ? "YES" : "NO",
                rData.writable ? "YES" : "NO",
                rData.executable ? "YES" : "NO"
                );


            MessageBoxA(nullptr, buff, ".rData Section Information", MB_OK);
        }else if (id == ".dataSection") {
            char buff[38000];

            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                dotDataa.virtualAddr,
                dotDataa.virtualSize,
                dotDataa.rawOffset,
                dotDataa.rawSize,
                dotDataa.characteristics,
                dotDataa.readable ? "YES" : "NO",
                dotDataa.writable ? "YES" : "NO",
                dotDataa.executable ? "YES" : "NO"
                );

            MessageBoxA(nullptr, buff, ".data Section Information", MB_OK);
        }

        else if (id == ".pdataSection") {
            char buff[38000];

            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                pdata.virtualAddr,
                pdata.virtualSize,
                pdata.rawOffset,
                pdata.rawSize,
                pdata.characteristics,
                pdata.readable ? "YES" : "NO",
                pdata.writable ? "YES" : "NO",
                pdata.executable ? "YES" : "NO"
                );

            MessageBoxA(nullptr, buff, ".pdata Section Information", MB_OK);
        }

        else if (id == ".idataSection") {
            char buff[38000];

            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                idata.virtualAddr,
                idata.virtualSize,
                idata.rawOffset,
                idata.rawSize,
                idata.characteristics,
                idata.readable ? "YES" : "NO",
                idata.writable ? "YES" : "NO",
                idata.executable ? "YES" : "NO"
                );

            MessageBoxA(nullptr, buff, ".idata Section Information", MB_OK);
        }

        else if (id == ".relocSection") {
            char buff[38000];

            sprintf_s(
                buff,
                sizeof(buff),
                "SECTION INFORMATION\n"
                "------------------------------\n"
                "Virtual Address:  0x%08X\n"
                "Virtual Size:     0x%08X\n"
                "Raw Offset:       0x%08X\n"
                "Raw Size:         0x%08X\n"
                "Characteristics:  0x%08X\n"
                "\n"
                "Permissions:\n"
                "Readable:         %s\n"
                "Writable:         %s\n"
                "Executable:       %s\n",
                Dotreloc.virtualAddr,
                Dotreloc.virtualSize,
                Dotreloc.rawOffset,
                Dotreloc.rawSize,
                Dotreloc.characteristics,
                Dotreloc.readable ? "YES" : "NO",
                Dotreloc.writable ? "YES" : "NO",
                Dotreloc.executable ? "YES" : "NO"
                );

            MessageBoxA(nullptr, buff, ".reloc Section Information", MB_OK);
        }



    });

}

MainWindow::~MainWindow()
{
    delete ui;
}

void MainWindow::on_pushButton_clicked()
{
    QString filePath = QFileDialog::getOpenFileName(this, "Load Binary into MasterParser", "", "*.exe");
    if (filePath.isEmpty()) return;
    ui->loggingBox->appendPlainText("[LOG] Mapping file into memory..\n[FILE:"+filePath+"]");
    QTreeWidgetItem * folder = new QTreeWidgetItem(ui->folderwithinfos);
    folder->setText(0,"PE-Basic Information");
    //QTreeWidgetItem* section1 = new QTreeWidgetItem(folder);
    //section1->setText(0, ".text"); //hier machen dass beim anklicken von der section in stacked widget was passiert (inhalt anzeigt)
    QTreeWidgetItem* moreoptions =  new QTreeWidgetItem(ui->folderwithinfos);
    moreoptions->setText(0, "Binary Exploration/Reverse E.");
    QTreeWidgetItem* disas_folder = new QTreeWidgetItem(moreoptions);
    disas_folder->setText(0, "View Disassembly (x64 only)");
    QTreeWidgetItem* decompiled_folder = new QTreeWidgetItem(moreoptions);
    decompiled_folder->setText(0, "View C-Pseudo Code");
    QTreeWidgetItem* import_table_tree = new QTreeWidgetItem(folder);
    import_table_tree->setText(0, "Import/Export Analysis");
    HANDLE fileHandle = CreateFileA(filePath.toStdString().c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (fileHandle != INVALID_HANDLE_VALUE){
        ui->loggingBox->appendPlainText("\n[LOG] File opened in memory with GENERIC_READ.");
    }else{
        ui->loggingBox->appendPlainText("\n[LOG] File can't be opened in GENERIC_READ|FILE_SHARE_READ mode.");
        return;
    }
    HANDLE handleMap = CreateFileMapping(fileHandle, NULL, PAGE_READONLY, 0, 0, NULL);
    if (!handleMap) {
        CloseHandle(fileHandle);
        return;
    }
    ui->loggingBox->appendPlainText("[LOG] File mapped with PAGE_READONLY.");
    LPVOID base = MapViewOfFile(handleMap, FILE_MAP_READ, 0,0,0);
    if (!base) {
        int err_code = GetLastError();
        ui->loggingBox->appendPlainText(QString("[ERROR] MapViewOfFile failed: %1").arg(err_code));
        CloseHandle(handleMap);
        CloseHandle(fileHandle);
        return;
    }
    PIMAGE_DOS_HEADER dosHeader = (PIMAGE_DOS_HEADER)base;
    if (dosHeader->e_magic == IMAGE_DOS_SIGNATURE){
        PIMAGE_NT_HEADERS64 ntHeaders = (PIMAGE_NT_HEADERS64)((BYTE*)base + dosHeader->e_lfanew);
        WORD dllChars = ntHeaders->OptionalHeader.DllCharacteristics;

        if (dllChars & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE){
            QTreeWidgetItem* section1 = new QTreeWidgetItem(folder);
            section1->setText(0, "ASLR");
            section1->setData(0, Qt::UserRole, "ASLR");
            auto& relocDir =
                ntHeaders->OptionalHeader.DataDirectory[
                    IMAGE_DIRECTORY_ENTRY_BASERELOC
            ];

            recTableThere = relocDir.VirtualAddress != 0 && relocDir.Size != 0;
            if (recTableThere){
                recTableInfos recInfoStruct = {0};
                recInfoStruct.sizeOfTable = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size;

                DWORD totalEntries = 0;
                PIMAGE_BASE_RELOCATION reloc =
                    (PIMAGE_BASE_RELOCATION)rvaToPtr(
                        relocDir.VirtualAddress,
                        (BYTE*)base,
                        ntHeaders
                        );
                BYTE* current = (BYTE*)reloc;
                BYTE* end = current + relocDir.Size;

                while (current + sizeof(IMAGE_BASE_RELOCATION) <= end)
                {
                    PIMAGE_BASE_RELOCATION block =
                        (PIMAGE_BASE_RELOCATION)current;
                    if (block->SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION))
                        break;
                    if (block->SizeOfBlock > end - current)
                        break;
                    DWORD entries =
                        (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION))
                        / sizeof(WORD);
                    totalEntries += entries;
                    current += block->SizeOfBlock;
                }
                recInfoStruct.numbersOfEntries = totalEntries;
                section1->setData(0, Qt::UserRole, "ASLR+RELOC_TABLE");
            }
        }
        else{
            QTreeWidgetItem* section1 = new QTreeWidgetItem(folder);
            section1->setText(0, "ASLR");
            section1->setData(0, Qt::UserRole, "!ASLR");
        }
        QTreeWidgetItem* section2 = new QTreeWidgetItem(folder);
        section2->setText(0, "DEP/NX");
        QString full_dep_nx = "";
        if (dllChars & 0x0100){
            QTreeWidgetItem* nx_entry = new QTreeWidgetItem(section2);
            nx_entry->setText(0, "NX_COMPAT");
            full_dep_nx += "nx_compat_";
            nx_entry->setData(0, Qt::UserRole, "nx_compat_");
        }
        if (dllChars & 0x4000){
            QTreeWidgetItem* guard_entry = new QTreeWidgetItem(section2);
            guard_entry->setText(0, "GUARD_CF");
            full_dep_nx += "guard_cf_";
            guard_entry->setData(0, Qt::UserRole, "guard_cf_");
        }
        if (dllChars & 0x0040){
            QTreeWidgetItem* dynamic_entry = new QTreeWidgetItem(section2);
            dynamic_entry->setText(0, "DYNAMIC_BASE");
            full_dep_nx += "dynamic_base_";
            dynamic_entry->setData(0, Qt::UserRole, "dynamic_base_");
        }

        section2->setData(0, Qt::UserRole, full_dep_nx);
        //dll's
        BYTE* fileBase = static_cast<BYTE*>(base);

        globalDllList.clear();
        globalFunctionNamesList.clear();
        globalFunctionAddrList.clear();
        globalTextSection.clear();
        imageBaseTemp = 0;
        DWORD importRva = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
        if (importRva) {
            auto desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(
                rvaToPtr(importRva, fileBase, ntHeaders)
                );

            while (desc && desc->Name != 0) {
                const char* dllName = reinterpret_cast<const char*>(
                    rvaToPtr(desc->Name, fileBase, ntHeaders)
                    );
                if (!dllName) break;
                globalDllList.emplace_back(dllName);

                DWORD thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                          : desc->FirstThunk;
                auto* thunk = reinterpret_cast<IMAGE_THUNK_DATA64*>(
                    rvaToPtr(thunkRva, fileBase, ntHeaders)
                    );

                if (thunk) {
                    DWORD idx = 0;
                    for (; thunk->u1.AddressOfData != 0; ++thunk, ++idx) {
                        if (IMAGE_SNAP_BY_ORDINAL64(thunk->u1.Ordinal)) {
                            std::ostringstream oss;
                            oss << dllName << "!ordinal#" << IMAGE_ORDINAL64(thunk->u1.Ordinal);
                            globalFunctionNamesList.emplace_back(oss.str());
                        } else {
                            auto byName = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(
                                rvaToPtr(static_cast<DWORD>(thunk->u1.AddressOfData),
                                         fileBase, ntHeaders)
                                );
                            if (byName && byName->Name[0]) {
                                std::ostringstream oss;
                                oss << dllName << "!" << reinterpret_cast<const char*>(byName->Name);
                                imageBaseTemp = ntHeaders->OptionalHeader.ImageBase;
                                globalFunctionNamesList.emplace_back(oss.str());
                            }
                        }
                        uintptr_t rva = desc->FirstThunk + idx * sizeof(IMAGE_THUNK_DATA64);
                        uintptr_t va  = ntHeaders->OptionalHeader.ImageBase + rva;
                        globalFunctionAddrList.push_back(va);
                    }
                }
                ++desc;
            }
        }

        QTreeWidgetItem* dllsListing = new QTreeWidgetItem(import_table_tree);
        dllsListing->setText(0, "Loaded Modules/DLLs");
        dllsListing->setData(0, Qt::UserRole, "dllsLoadedSuccessfully");
        QTreeWidgetItem* functionListing = new QTreeWidgetItem(import_table_tree);
        functionListing->setText(0, "Imported Functions and VA");
        functionListing->setData(0, Qt::UserRole, "functionsListedSuccessfully");
        QTreeWidgetItem* searchListing = new QTreeWidgetItem(import_table_tree);
        searchListing->setText(0, "Search Function");
        searchListing->setData(0, Qt::UserRole, "searchFunction");


        //hier als nächstes alle strings anzeigen aus der .text section

        QTreeWidgetItem* SectionListing = new QTreeWidgetItem(folder);
        SectionListing->setText(0, "All Sections found");
        QTreeWidgetItem* dotText = new QTreeWidgetItem(SectionListing);
        dotText->setText(0, ".text");
        dotText->setData(0, Qt::UserRole, ".textSection");
        QTreeWidgetItem* dotRData = new QTreeWidgetItem(SectionListing);
        dotRData->setText(0, ".rdata");
        dotRData->setData(0, Qt::UserRole, ".rDataSection");
        QTreeWidgetItem* dotData = new QTreeWidgetItem(SectionListing);
        dotData->setText(0, ".data");
        dotData->setData(0, Qt::UserRole, ".dataSection");
        QTreeWidgetItem* dotPData = new QTreeWidgetItem(SectionListing);
        dotPData->setText(0, ".pdata");
        dotPData->setData(0, Qt::UserRole, ".pdataSection");
        QTreeWidgetItem* dotIdData = new QTreeWidgetItem(SectionListing);
        dotIdData->setText(0, ".idata");
        dotIdData->setData(0, Qt::UserRole, ".idataSection");
        QTreeWidgetItem* dotRelocc = new QTreeWidgetItem(SectionListing);
        dotRelocc->setText(0, ".reloc");
        dotRelocc->setData(0, Qt::UserRole, ".relocSection");
        IMAGE_SECTION_HEADER* section = IMAGE_FIRST_SECTION(ntHeaders);
        DWORD fileSize = GetFileSize(fileHandle, NULL);
        BYTE* buffer = static_cast<BYTE*>(base);
        for (DWORD INIT = 0; INIT < ntHeaders->FileHeader.NumberOfSections; INIT++){
            if (strcmp((char*)section[INIT].Name , ".text") == 0){
                BYTE* data =buffer + section[INIT].PointerToRawData;
                DWORD size = section[INIT].SizeOfRawData;
                std::string currData;
                for (DWORD j = 0; j < size; j++)
                {
                    unsigned char c = data[j];

                    if (c >= 32 && c <= 126)
                    {
                        currData += static_cast<char>(c);
                    }
                    else
                    {
                        if (currData.length() >= 4)
                            globalTextSection.push_back(currData);

                        currData.clear();
                    }
                }
                if (currData.length() >= 4){
                    globalTextSection.push_back(currData);
                }
                dotTextSection.virtualAddr = section[INIT].VirtualAddress;
                dotTextSection.virtualSize = section[INIT].Misc.VirtualSize;
                dotTextSection.rawOffset = section[INIT].PointerToRawData;
                dotTextSection.rawSize = section[INIT].SizeOfRawData;
                dotTextSection.characteristics = section[INIT].Characteristics;
                dotTextSection.readable = dotTextSection.characteristics & IMAGE_SCN_MEM_READ;
                dotTextSection.writable = dotTextSection.characteristics & IMAGE_SCN_MEM_WRITE;
                dotTextSection.executable = dotTextSection.characteristics & IMAGE_SCN_MEM_EXECUTE;

            }
            if (strcmp((char*)section[INIT].Name, ".rdata") == 0){
                rData.virtualAddr = section[INIT].VirtualAddress;
                rData.virtualSize = section[INIT].Misc.VirtualSize;
                rData.rawOffset = section[INIT].PointerToRawData;
                rData.rawSize = section[INIT].SizeOfRawData;
                rData.characteristics = section[INIT].Characteristics;
                rData.readable = rData.characteristics & IMAGE_SCN_MEM_READ;
                rData.writable = rData.characteristics & IMAGE_SCN_MEM_WRITE;
                rData.executable = rData.characteristics & IMAGE_SCN_MEM_EXECUTE;
            }
            if (strcmp((char*)section[INIT].Name, ".data") == 0) {

                dotDataa.virtualAddr = section[INIT].VirtualAddress;
                dotDataa.virtualSize = section[INIT].Misc.VirtualSize;
                dotDataa.rawOffset = section[INIT].PointerToRawData;
                dotDataa.rawSize = section[INIT].SizeOfRawData;
                dotDataa.characteristics = section[INIT].Characteristics;

                dotDataa.readable = dotDataa.characteristics & IMAGE_SCN_MEM_READ;
                dotDataa.writable = dotDataa.characteristics & IMAGE_SCN_MEM_WRITE;
                dotDataa.executable = dotDataa.characteristics & IMAGE_SCN_MEM_EXECUTE;
            }

            if (strcmp((char*)section[INIT].Name, ".pdata") == 0) {

                pdata.virtualAddr = section[INIT].VirtualAddress;
                pdata.virtualSize = section[INIT].Misc.VirtualSize;
                pdata.rawOffset = section[INIT].PointerToRawData;
                pdata.rawSize = section[INIT].SizeOfRawData;
                pdata.characteristics = section[INIT].Characteristics;

                pdata.readable = pdata.characteristics & IMAGE_SCN_MEM_READ;
                pdata.writable = pdata.characteristics & IMAGE_SCN_MEM_WRITE;
                pdata.executable = pdata.characteristics & IMAGE_SCN_MEM_EXECUTE;
            }

            if (strcmp((char*)section[INIT].Name, ".idata") == 0) {

                idata.virtualAddr = section[INIT].VirtualAddress;
                idata.virtualSize = section[INIT].Misc.VirtualSize;
                idata.rawOffset = section[INIT].PointerToRawData;
                idata.rawSize = section[INIT].SizeOfRawData;
                idata.characteristics = section[INIT].Characteristics;

                idata.readable = idata.characteristics & IMAGE_SCN_MEM_READ;
                idata.writable = idata.characteristics & IMAGE_SCN_MEM_WRITE;
                idata.executable = idata.characteristics & IMAGE_SCN_MEM_EXECUTE;
            }

            if (strcmp((char*)section[INIT].Name, ".reloc") == 0) {

                Dotreloc.virtualAddr = section[INIT].VirtualAddress;
                Dotreloc.virtualSize = section[INIT].Misc.VirtualSize;
                Dotreloc.rawOffset = section[INIT].PointerToRawData;
                Dotreloc.rawSize = section[INIT].SizeOfRawData;
                Dotreloc.characteristics = section[INIT].Characteristics;

                Dotreloc.readable = Dotreloc.characteristics & IMAGE_SCN_MEM_READ;
                Dotreloc.writable = Dotreloc.characteristics & IMAGE_SCN_MEM_WRITE;
                Dotreloc.executable = Dotreloc.characteristics & IMAGE_SCN_MEM_EXECUTE;
            }
        }

        QTreeWidgetItem* peHeaderValidation= new QTreeWidgetItem(folder);
        peHeaderValidation->setText(0, "PE Header Validation");
        QTreeWidgetItem* signaturee = new QTreeWidgetItem(peHeaderValidation);
        signaturee->setText(0, "PE-Signature");
        signaturee->setData(0, Qt::UserRole, "pe_signature");
        QTreeWidgetItem* machine_type = new QTreeWidgetItem(peHeaderValidation);
        machine_type->setText(0, "Machine-Type");
        machine_type->setData(0, Qt::UserRole, "machine_type");
        QTreeWidgetItem* entry_point_analysis = new QTreeWidgetItem(folder);
        entry_point_analysis->setText(0, "Entry Point Analysis");









    }




    //completed
}

