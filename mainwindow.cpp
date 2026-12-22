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
        if (id == "ASLR"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]");
        }else if (id == "!ASLR"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> disabled]");
        }else if (id == "ASLR+RELOC_TABLE"){
            ui->stackedWidget->setCurrentIndex(0);
            ui->result_box->setPlainText("[DYNAMIC_BASE -> enabled]\n[RELOC_TABLE -> enabled]");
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
        QTreeWidgetItem * folder = new QTreeWidgetItem(ui->folderwithinfos);
    folder->setText(0,"Sections");
    //QTreeWidgetItem* section1 = new QTreeWidgetItem(folder);
    //section1->setText(0, ".text"); //hier machen dass beim anklicken von der section in stacked widget was passiert (inhalt anzeigt)
    QTreeWidgetItem* moreoptions =  new QTreeWidgetItem(ui->folderwithinfos);
    moreoptions->setText(0, "Binary Exploration/Reverse E.");
    QTreeWidgetItem* disas_folder = new QTreeWidgetItem(moreoptions);
    disas_folder->setText(0, "View Disassembly (x64 only)");
    QTreeWidgetItem* decompiled_folder = new QTreeWidgetItem(moreoptions);
    decompiled_folder->setText(0, "View C-Pseudo Code");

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
    }

    //completed
}

