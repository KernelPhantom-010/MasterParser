#include <windows.h>
#include "mainwindow.h"
#include "ui_mainwindow.h"
#include <QFileDialog>
#include <QFile>
#include <iostream>
#pragma comment(lib, "user32.lib")
bool recTableThere = false;
struct recTableInfos{
    ULONG sizeOfTable;
    DWORD numbersOfEntries;
};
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

    ui->centralwidget->setStyleSheet("background-color: black;");

    connect(ui->folderwithinfos, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* item, int column){
        QString id = item->data(0, Qt::UserRole).toString();
        //ASLR check here
        if (id == "ASLR"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]");
        }else if (id == "!ASLR"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> disabled]");
        }else if (id == "ASLR+RELOC_TABLE"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]\n[RELOC_TABLE -> enabled]");
        //DEP/NEX check here
        }else if (id == "nx_compat_guard_cf_dynamic_base_"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
            ui->result_box->appendPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
            ui->result_box->appendPlainText("[DYNAMIC_BASE -> enabled  ! Image is reloctable!]\n");
        }else if (id == "nx_compat_guard_cf_"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
            ui->result_box->appendPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
        }else if (id == "nx_compat_"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[NX_COMPAT -> enabled ! Image is DEP-compatible (Stack/Heap is NOT executable!)]\n");
        }else if (id == "guard_cf_"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[GUARD_CF -> enabled ! Control Flow Guard is active!]\n");
        }else if (id == "dynamic_base_"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled  ! Image is reloctable!]\n");
        }
        //High Entropy Check here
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
    QTreeWidgetItem* import_table_tree = new QTreeWidgetItem(moreoptions);
    import_table_tree->setText(0, "Import/Export Analysis");
    HANDLE fileHandle = CreateFileA(filePath.toStdString().c_str(), GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (fileHandle != INVALID_HANDLE_VALUE){
        MessageBoxA(NULL, "All ", "Good", MB_OK);
    }else{
         MessageBoxA(NULL, "Warning ", "Unc", MB_OK);
        int return_val = GetLastError();
         char err_msg[256];
        sprintf(err_msg, "Err -> %d", return_val);
         MessageBoxA(NULL, err_msg, "Title", MB_OK);
    }

    HANDLE handleMap = CreateFileMapping(fileHandle, NULL, PAGE_READONLY, 0, 0, NULL);
    bool mapok = handleMap != INVALID_HANDLE_VALUE ? true : false ;
    if (!mapok) {MessageBoxA(NULL, "CreateFileMapping Error", "Title", MB_OK);return;}

    LPVOID base = MapViewOfFile(handleMap, FILE_MAP_READ, 0,0,0);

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
        std::vector<std::string> dllNames = {0};
        try {
            DWORD rva_todlls = ntHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
            PIMAGE_IMPORT_DESCRIPTOR desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(static_cast<BYTE*>(base) + rva_todlls);

            while (desc->Name != 0){
                dllNames.push_back(reinterpret_cast<char*>(static_cast<BYTE*>(base) + desc->Name));
                desc++;
            }

        } catch (std::exception &e) {
        }

        //hier neues QTreeWidget unter import_table_tree. Dem dann setData und setText hinzufügen, und anstatt plaintextEdit field, ein listWidget anzeigen.

    }




    //completed
}

