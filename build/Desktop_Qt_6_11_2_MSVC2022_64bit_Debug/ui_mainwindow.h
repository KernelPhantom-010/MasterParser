/********************************************************************************
** Form generated from reading UI file 'mainwindow.ui'
**
** Created by: Qt User Interface Compiler version 6.11.2
**
** WARNING! All changes made in this file will be lost when recompiling UI file!
********************************************************************************/

#ifndef UI_MAINWINDOW_H
#define UI_MAINWINDOW_H

#include <QtCore/QVariant>
#include <QtWidgets/QApplication>
#include <QtWidgets/QHBoxLayout>
#include <QtWidgets/QHeaderView>
#include <QtWidgets/QMainWindow>
#include <QtWidgets/QPlainTextEdit>
#include <QtWidgets/QPushButton>
#include <QtWidgets/QStackedWidget>
#include <QtWidgets/QStatusBar>
#include <QtWidgets/QTreeWidget>
#include <QtWidgets/QVBoxLayout>
#include <QtWidgets/QWidget>

QT_BEGIN_NAMESPACE

class Ui_MainWindow
{
public:
    QWidget *centralwidget;
    QVBoxLayout *verticalLayout;
    QPushButton *pushButton;
    QHBoxLayout *horizontalLayout;
    QTreeWidget *folderwithinfos;
    QStackedWidget *stackedWidget;
    QWidget *page;
    QVBoxLayout *pageLayout;
    QPlainTextEdit *result_box;
    QWidget *page_2;
    QPlainTextEdit *plainTextEdit;
    QStatusBar *statusbar;

    void setupUi(QMainWindow *MainWindow)
    {
        if (MainWindow->objectName().isEmpty())
            MainWindow->setObjectName("MainWindow");
        MainWindow->resize(1348, 671);
        centralwidget = new QWidget(MainWindow);
        centralwidget->setObjectName("centralwidget");
        verticalLayout = new QVBoxLayout(centralwidget);
        verticalLayout->setSpacing(14);
        verticalLayout->setObjectName("verticalLayout");
        verticalLayout->setContentsMargins(18, 18, 18, 18);
        pushButton = new QPushButton(centralwidget);
        pushButton->setObjectName("pushButton");
        QFont font;
        font.setFamilies({QString::fromUtf8("Corbel")});
        font.setPointSize(10);
        pushButton->setFont(font);
        pushButton->setCursor(QCursor(Qt::CursorShape::PointingHandCursor));

        verticalLayout->addWidget(pushButton, 0, Qt::AlignmentFlag::AlignLeft);

        horizontalLayout = new QHBoxLayout();
        horizontalLayout->setSpacing(14);
        horizontalLayout->setObjectName("horizontalLayout");
        folderwithinfos = new QTreeWidget(centralwidget);
        folderwithinfos->setObjectName("folderwithinfos");
        folderwithinfos->setFont(font);

        horizontalLayout->addWidget(folderwithinfos);

        stackedWidget = new QStackedWidget(centralwidget);
        stackedWidget->setObjectName("stackedWidget");
        page = new QWidget();
        page->setObjectName("page");
        pageLayout = new QVBoxLayout(page);
        pageLayout->setObjectName("pageLayout");
        result_box = new QPlainTextEdit(page);
        result_box->setObjectName("result_box");
        result_box->setFont(font);
        result_box->setReadOnly(true);

        pageLayout->addWidget(result_box);

        stackedWidget->addWidget(page);
        page_2 = new QWidget();
        page_2->setObjectName("page_2");
        stackedWidget->addWidget(page_2);

        horizontalLayout->addWidget(stackedWidget);

        horizontalLayout->setStretch(0, 1);
        horizontalLayout->setStretch(1, 3);

        verticalLayout->addLayout(horizontalLayout);

        plainTextEdit = new QPlainTextEdit(centralwidget);
        plainTextEdit->setObjectName("plainTextEdit");
        plainTextEdit->setFont(font);
        plainTextEdit->setReadOnly(true);

        verticalLayout->addWidget(plainTextEdit);

        verticalLayout->setStretch(1, 7);
        verticalLayout->setStretch(2, 3);
        MainWindow->setCentralWidget(centralwidget);
        statusbar = new QStatusBar(MainWindow);
        statusbar->setObjectName("statusbar");
        statusbar->setVisible(false);
        MainWindow->setStatusBar(statusbar);

        retranslateUi(MainWindow);

        QMetaObject::connectSlotsByName(MainWindow);
    } // setupUi

    void retranslateUi(QMainWindow *MainWindow)
    {
        MainWindow->setWindowTitle(QCoreApplication::translate("MainWindow", "MasterParser", nullptr));
        pushButton->setText(QCoreApplication::translate("MainWindow", "Load Binary", nullptr));
        QTreeWidgetItem *___qtreewidgetitem = folderwithinfos->headerItem();
        ___qtreewidgetitem->setText(0, QCoreApplication::translate("MainWindow", "PE-Crown", nullptr));
    } // retranslateUi

};

namespace Ui {
    class MainWindow: public Ui_MainWindow {};
} // namespace Ui

QT_END_NAMESPACE

#endif // UI_MAINWINDOW_H
