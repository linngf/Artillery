/*
 * Decompiled with CFR 0.152, patched for plugin single-check.
 */
package com.artillery.controller;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.JSONObject;
import com.alibaba.fastjson.serializer.SerializerFeature;
import com.artillery.core.Constants;
import com.artillery.entity.TablePlugin;
import com.artillery.entity.TableTask;
import com.artillery.entity.Task;
import com.artillery.util.PayloadHelper;
import com.artillery.util.StageManager;
import com.artillery.util.helper;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import javafx.application.Platform;
import javafx.beans.value.ChangeListener;
import javafx.beans.value.ObservableValue;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.event.ActionEvent;
import javafx.fxml.FXML;
import javafx.fxml.FXMLLoader;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckMenuItem;
import javafx.scene.control.ChoiceBox;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.MenuButton;
import javafx.scene.control.ScrollPane;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.paint.Color;
import javafx.scene.paint.Paint;
import javafx.scene.text.Font;
import javafx.scene.text.Text;
import javafx.scene.text.TextFlow;
import javafx.stage.Stage;

public class MainController {
    public TaskController taskController;
    public ObservableList<TableTask> tableTaskData;
    public ObservableList<TablePlugin> tablePluginData;
    @FXML
    public Label versionLabel;
    @FXML
    public Label authorLabel;
    @FXML
    public Label aboutlauthorabel;
    @FXML
    public Label aboutversionlabel;
    @FXML
    public Label proxyStatusLabel;
    @FXML
    public TableView taskTable;
    @FXML
    public TableView pluginTable;
    @FXML
    public SplitPane scansplitpane;
    @FXML
    public ScrollPane scanscrollpane;
    @FXML
    public TableColumn yyyy;
    @FXML
    public ChoiceBox payloadtype;
    @FXML
    public ChoiceBox exploit;
    @FXML
    public TextField checkTarget;
    @FXML
    public Button checkButton;
    @FXML
    public Button deepCheckButton;
    @FXML
    public TextField callbackDomain;
    @FXML
    public Label checkResultLabel;
    public ObservableList consoleText;
    public ObservableList consoleText1;
    private PrintStream ps;
    private PrintStream ps1;
    @FXML
    private TextFlow scanconsole;
    @FXML
    private TextArea exploitTextArea;
    @FXML
    private TextFlow useconsole;
    @FXML
    private TabPane mainTab;
    @FXML
    private Tab tabUse;
    private Class<?> useClazz;

    public void initialize() throws Exception {
        this.initBottomBar();
        this.consoleText = this.scanconsole.getChildren();
        this.scanconsole.setLineSpacing(4.0);
        this.ps = new ConsolePrint(this.consoleText);
        System.setOut(this.ps);
        this.mainTab.getSelectionModel().selectedItemProperty().addListener(new ChangeListener(){

            public void changed(ObservableValue observable, Object oldValue, Object newValue) {
                if ("\u5229\u7528".equals(((Tab)MainController.this.mainTab.getSelectionModel().getSelectedItem()).getText())) {
                    System.setOut(MainController.this.ps1);
                } else if ("\u626b\u63cf".equals(((Tab)MainController.this.mainTab.getSelectionModel().getSelectedItem()).getText())) {
                    System.setOut(MainController.this.ps);
                }
            }
        });
        helper.SystemStatus();
        this.tableTaskData = FXCollections.observableArrayList();
        this.taskTable.setItems(this.tableTaskData);
        this.tablePluginData = FXCollections.observableArrayList();
        this.pluginTable.setItems(this.tablePluginData);
        this.InitPluginTable();
        this.payloadtype.getItems().setAll(PayloadHelper.getPayloadType("Plugin/"));
        StageManager.CONTROLLER.put("MainController", this);
        this.taskController = new TaskController(10);
    }

    private void initBottomBar() {
        this.versionLabel.setText(String.format(this.versionLabel.getText(), Constants.VERSION));
        this.aboutversionlabel.setText(String.format(this.aboutversionlabel.getText(), Constants.VERSION));
        this.authorLabel.setText(String.format(this.authorLabel.getText(), Constants.AUTHOR));
        this.aboutlauthorabel.setText(String.format(this.aboutlauthorabel.getText(), Constants.AUTHOR));
    }

    @FXML
    void TaskAdd(ActionEvent event) throws IOException {
        Stage newTargetStage = new Stage();
        Parent root = (Parent)FXMLLoader.load((URL)this.getClass().getResource("/fxml/newtask.fxml"));
        newTargetStage.setTitle("-\u6dfb\u52a0\u4efb\u52a1-");
        Scene scene = new Scene(root);
        MenuButton choices = new MenuButton("Obst");
        List<CheckMenuItem> items = Arrays.asList(new CheckMenuItem("Apfel"), new CheckMenuItem("Banane"), new CheckMenuItem("Birne"), new CheckMenuItem("Kiwi"));
        choices.getItems().addAll(items);
        ListView selectedItems = new ListView();
        for (CheckMenuItem item : items) {
            item.selectedProperty().addListener((observableValue, oldValue, newValue) -> {
                if (newValue.booleanValue()) {
                    selectedItems.getItems().add((Object)item.getText());
                } else {
                    selectedItems.getItems().remove((Object)item.getText());
                }
            });
        }
        BorderPane borderPane = new BorderPane();
        borderPane.setTop((Node)choices);
        borderPane.setCenter((Node)selectedItems);
        newTargetStage.setScene(scene);
        newTargetStage.show();
        StageManager.STAGE.put("newTargetStage", newTargetStage);
    }

    @FXML
    void TaskDelete(ActionEvent event) throws ClassNotFoundException, IllegalAccessException, InstantiationException, MalformedURLException {
        Task task = ((TableTask)this.taskTable.getSelectionModel().getSelectedItem()).getTaskTask();
        this.tableTaskData.remove(task.getTaskId());
    }

    @FXML
    void TaskExploit(ActionEvent event) throws ClassNotFoundException, IllegalAccessException, InstantiationException, MalformedURLException {
        String payloadType = ((TableTask)this.taskTable.getSelectionModel().getSelectedItem()).getTaskType();
        String payloadName = ((TableTask)this.taskTable.getSelectionModel().getSelectedItem()).getTaskVul() + ".class";
        this.mainTab.getSelectionModel().select(this.tabUse);
        this.payloadtype.setValue((Object)payloadType);
        this.exploit.setValue((Object)payloadName);
    }

    @FXML
    void VulInfo(ActionEvent event) {
        Task task = ((TableTask)this.taskTable.getSelectionModel().getSelectedItem()).getTaskTask();
        this.AlertTask(task);
    }

    public void selectType(ActionEvent event) throws ClassNotFoundException, NoSuchMethodException, InstantiationException, IllegalAccessException, MalformedURLException {
        if (this.payloadtype.getValue() == null) {
            return;
        }
        String targetType = (String)this.payloadtype.getValue();
        ArrayList<String> payloads = PayloadHelper.getPayload("Plugin/" + targetType + "/payloads");
        this.exploit.getItems().setAll(new Object[0]);
        for (int i = 0; i < payloads.size(); ++i) {
            this.exploit.getItems().addAll(new Object[]{payloads.get(i)});
        }
    }

    public void selectExploit(ActionEvent event) throws MalformedURLException, ClassNotFoundException, IllegalAccessException, InstantiationException {
        Field[] fields;
        String targetType = (String)this.payloadtype.getValue();
        String exploitName = (String)this.exploit.getValue();
        ArrayList<URL> urllist = new ArrayList<URL>();
        File file = new File("Plugin/" + targetType + "/payloads");
        URL url = file.toURI().toURL();
        urllist.add(url);
        ArrayList<String> jars = PayloadHelper.getJar("Plugin/" + targetType + "/libs");
        for (String jar : jars) {
            urllist.add(new File("Plugin/" + targetType + "/libs/" + jar).toURI().toURL());
        }
        URL[] urls = urllist.toArray(new URL[urllist.size()]);
        URLClassLoader loader = new URLClassLoader(urls);
        this.useClazz = loader.loadClass(exploitName.split("\\.")[0]);
        Object obj = this.useClazz.newInstance();
        HashMap<String, String> hm = new HashMap<String, String>();
        for (Field field : fields = this.useClazz.getDeclaredFields()) {
            if (field.getGenericType().toString().equals("class java.lang.String")) {
                field.setAccessible(true);
                hm.put(field.getName(), (String)field.get(obj));
                continue;
            }
            System.out.println(obj.getClass().getName() + "\u63d2\u4ef6\u5c5e\u6027\u5e94\u8be5\u4e3aString\u7c7b\u578b\r\n");
        }
        JSONObject object = JSONObject.parseObject((String)((String)hm.get("expArgs")));
        String pretty = JSON.toJSONString((Object)object, (SerializerFeature[])new SerializerFeature[]{SerializerFeature.PrettyFormat, SerializerFeature.WriteMapNullValue, SerializerFeature.WriteDateUseDateFormat});
        this.exploitTextArea.setText("");
        this.exploitTextArea.appendText(pretty);
    }

    public void runExp(ActionEvent event) throws NoSuchMethodException, IllegalAccessException, InstantiationException {
        String targetType = (String)this.payloadtype.getValue();
        String exploitName = (String)this.exploit.getValue();
        String exploitArgs = this.exploitTextArea.getText();
        HashMap argsMaps = (HashMap)JSON.parseObject((String)exploitArgs, HashMap.class);
        String result = "\u65e0";
        try {
            Object obj = this.useClazz.newInstance();
            Method method = this.useClazz.getMethod("Exploit", HashMap.class);
            result = (String)method.invoke(obj, argsMaps);
        }
        catch (Exception e) {
            System.out.println("EXP\u8fd0\u884c\u5f02\u5e38\uff01");
        }
        System.out.println("\u6267\u884c\u7ed3\u679c\uff1a" + result);
    }

    @FXML
    void runPluginCheck(ActionEvent event) {
        String targetType = this.payloadtype.getValue() == null ? null : this.payloadtype.getValue().toString();
        String payloadName = this.exploit.getValue() == null ? null : this.exploit.getValue().toString();
        String target = this.checkTarget.getText() == null ? "" : this.checkTarget.getText().trim();
        if (targetType == null || payloadName == null || target.isEmpty()) {
            this.showCheckAlert(Alert.AlertType.WARNING, "请选择类型、插件并填写目标地址");
            return;
        }
        if (!target.startsWith("http://") && !target.startsWith("https://")) {
            target = "http://" + target;
        }
        target = helper.UrlCheck(target);
        if ("0".equals(target)) {
            this.showCheckAlert(Alert.AlertType.WARNING, "Url \u683c\u5f0f\u9519\u8bef\uff01");
            return;
        }
        final String url = target;
        final String pocName = payloadName;
        final String pocType = targetType;
        this.checkButton.setDisable(true);
        this.deepCheckButton.setDisable(true);
        this.checkResultLabel.setText("\u68c0\u6d4b\u4e2d...");
        System.out.println("[Check] \u7c7b\u578b\uff1a" + pocType + "  \u63d2\u4ef6\uff1a" + pocName + "  \u76ee\u6807\uff1a" + url);
        new Thread(new Runnable(){

            public void run() {
                final String result = MainController.this.runCheck(pocType, pocName, url);
                System.out.println("[Check] \u7ed3\u679c\uff1a" + result);
                Platform.runLater(new Runnable(){

                    public void run() {
                        MainController.this.checkButton.setDisable(false);
                        MainController.this.deepCheckButton.setDisable(false);
                        MainController.this.checkResultLabel.setText(result);
                        MainController.this.showCheckAlert(Alert.AlertType.INFORMATION, result);
                    }
                });
            }
        }, "plugin-check").start();
    }

    @FXML
    void runPluginDeepCheck(ActionEvent event) {
        String targetType = this.payloadtype.getValue() == null ? null : this.payloadtype.getValue().toString();
        String payloadName = this.exploit.getValue() == null ? null : this.exploit.getValue().toString();
        String target = this.checkTarget.getText() == null ? "" : this.checkTarget.getText().trim();
        if (targetType == null || payloadName == null || target.isEmpty()) {
            this.showCheckAlert(Alert.AlertType.WARNING, "\u8bf7\u9009\u62e9\u7c7b\u578b\u3001\u63d2\u4ef6\u5e76\u586b\u5199\u76ee\u6807\u5730\u5740");
            return;
        }
        if (!target.startsWith("http://") && !target.startsWith("https://")) {
            target = "http://" + target;
        }
        target = helper.UrlCheck(target);
        if ("0".equals(target)) {
            this.showCheckAlert(Alert.AlertType.WARNING, "Url \u683c\u5f0f\u9519\u8bef\uff01");
            return;
        }
        final String url = target;
        final String pocName = payloadName;
        final String pocType = targetType;
        final String callback = this.callbackDomain.getText() == null ? "" : this.callbackDomain.getText().trim();
        this.checkButton.setDisable(true);
        this.deepCheckButton.setDisable(true);
        this.checkResultLabel.setText("\u6df1\u5165\u9a8c\u8bc1\u4e2d...");
        System.out.println("[Verify] \u7c7b\u578b\uff1a" + pocType + "  \u63d2\u4ef6\uff1a" + pocName + "  \u76ee\u6807\uff1a" + url + (callback.isEmpty() ? "  \u56de\u8fde\uff1a\u81ea\u52a8(dnslog.cn)" : "  \u56de\u8fde\uff1a" + callback));
        new Thread(new Runnable(){

            public void run() {
                final String result = MainController.this.runVerify(pocType, pocName, url, callback);
                System.out.println("[Verify] \u7ed3\u679c\uff1a" + result);
                Platform.runLater(new Runnable(){

                    public void run() {
                        MainController.this.checkButton.setDisable(false);
                        MainController.this.deepCheckButton.setDisable(false);
                        MainController.this.checkResultLabel.setText(result);
                        MainController.this.showCheckAlert(Alert.AlertType.INFORMATION, result);
                    }
                });
            }
        }, "plugin-verify").start();
    }

    public String runCheck(String targetType, String payloadName, String target) {
        String result;
        try {
            URLClassLoader loader = this.buildPayloadLoader(targetType, payloadName);
            Class<?> cls = loader.loadClass(payloadName.split("\\.")[0]);
            Object obj = cls.newInstance();
            Method method = cls.getMethod("Check", String.class);
            result = String.valueOf(method.invoke(obj, target));
        }
        catch (Throwable e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            System.out.println("[Check] \u63d2\u4ef6\u6267\u884c\u5f02\u5e38\uff1a" + cause);
            cause.printStackTrace();
            result = "Check \u6267\u884c\u5f02\u5e38\uff1a" + cause;
        }
        return result;
    }

    public String runVerify(String targetType, String payloadName, String target, String callbackDomain) {
        String result;
        try {
            URLClassLoader loader = this.buildPayloadLoader(targetType, payloadName);
            Class<?> cls = loader.loadClass(payloadName.split("\\.")[0]);
            Object obj = cls.newInstance();
            Method method;
            try {
                method = cls.getMethod("Verify", String.class, String.class);
            }
            catch (NoSuchMethodException e) {
                return "\u8be5\u63d2\u4ef6\u672a\u5b9e\u73b0 Verify \u6df1\u5165\u9a8c\u8bc1\uff08\u5185\u7f6e\u63d2\u4ef6\u5747\u5df2\u652f\u6301\uff09";
            }
            result = String.valueOf(method.invoke(obj, target, callbackDomain));
        }
        catch (Throwable e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            System.out.println("[Verify] \u63d2\u4ef6\u6267\u884c\u5f02\u5e38\uff1a" + cause);
            cause.printStackTrace();
            result = "\u6df1\u5165\u9a8c\u8bc1\u6267\u884c\u5f02\u5e38\uff1a" + cause;
        }
        return result;
    }

    private URLClassLoader buildPayloadLoader(String targetType, String payloadName) throws MalformedURLException {
        ArrayList<URL> urllist = new ArrayList<URL>();
        urllist.add(new File("Plugin/" + targetType + "/payloads").toURI().toURL());
        ArrayList<String> jars = PayloadHelper.getJar("Plugin/" + targetType + "/libs");
        for (String jar : jars) {
            urllist.add(new File("Plugin/" + targetType + "/libs/" + jar).toURI().toURL());
        }
        if (payloadName.endsWith(".jar")) {
            urllist.add(new File("Plugin/" + targetType + "/payloads/" + payloadName).toURI().toURL());
        }
        return new URLClassLoader(urllist.toArray(new URL[urllist.size()]));
    }

    void showCheckAlert(Alert.AlertType type, String content) {
        Alert alert = new Alert(type);
        alert.setTitle("\u63d2\u4ef6CHECK");
        alert.setHeaderText(this.exploit.getValue() == null ? null : this.exploit.getValue().toString());
        alert.setContentText(content);
        alert.showAndWait();
    }

    void AlertTask(Task task) {
        Alert alert = new Alert(Alert.AlertType.INFORMATION);
        alert.setTitle(task.getTaskTarget());
        alert.setHeaderText(task.getTaskName());
        String content = "-\u6f0f\u6d1e\u4fe1\u606f-\n";
        HashMap<String, String> payloadInfo = task.getTaskPayloadInfo();
        for (String key : payloadInfo.keySet()) {
            if ("expArgs".equals(key)) continue;
            content = content + key + ": " + payloadInfo.get(key) + "\n";
        }
        content = content + "\n\n-\u626b\u63cf\u7ed3\u679c-\n";
        content = content + task.getTaskResult();
        alert.setContentText(content);
        alert.showAndWait();
    }

    void InitPluginTable() {
        List<String> pluginType = PayloadHelper.getPayloadType("Plugin/");
        int pluginId = 1;
        for (String type : pluginType) {
            ArrayList<String> payloads = PayloadHelper.getPayload("Plugin/" + type + "/payloads");
            for (String payload : payloads) {
                this.tablePluginData.add(new TablePlugin(pluginId, payload, type, System.getProperty("user.dir") + "/Plugin/" + type + "/payloads/" + payload));
                ++pluginId;
            }
        }
    }

    public class ConsolePrint
    extends PrintStream {
        ObservableList console;

        public ConsolePrint(ObservableList console) {
            super(new ByteArrayOutputStream());
            this.console = console;
        }

        @Override
        public void write(byte[] buf, int off, int len) {
            String string = new String(buf, off, len);
            if (!string.equals("\n") && !string.equals("\r\n")) {
                String date = helper.getNowTime();
                Text textDate = new Text(date + "     ");
                textDate.setFont(new Font(11.0));
                textDate.setFill((Paint)Color.rgb((int)95, (int)99, (int)104));
                this.print(textDate);
            }
            Text text = new Text(string);
            text = new Text(string);
            text.setFont(new Font(14.0));
            text.setFill((Paint)Color.rgb((int)198, (int)198, (int)201));
            this.print(text);
        }

        public void print(Text text) {
            Platform.runLater(() -> this.console.add((Object)text));
        }
    }
}
