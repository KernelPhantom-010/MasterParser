// mainwindow.h
#ifndef MAINWINDOW_H
#define MAINWINDOW_H

#include <QMainWindow>
#include <QWidget>          // für QWidget*

QT_BEGIN_NAMESPACE
namespace Ui { class MainWindow; }
QT_END_NAMESPACE

class MainWindow : public QMainWindow
{
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow();

private slots:
    void on_pushButton_clicked();

private:
    Ui::MainWindow *ui;
    QWidget *m_contentWidget = nullptr;

    // nur Deklaration – Implementierung in mainwindow.cpp
    QWidget *replaceContent(QWidget *newWidget);
};

#endif // MAINWINDOW_H