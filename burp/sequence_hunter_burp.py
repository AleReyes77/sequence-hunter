# -*- coding: utf-8 -*-
"""Extension de Burp Suite: envia las peticiones elegidas a la consola de Sequence Hunter.

Burp ejecuta sus extensiones de Python con Jython 2.7, por eso este archivo usa la
sintaxis antigua. Se instala en Extensions > Installed > Add > Python.
"""

import base64
import json
import threading
from xml.sax.saxutils import escape

from burp import IBurpExtender, IContextMenuFactory
from java.util import ArrayList
from javax.swing import JMenuItem

try:
    import urllib2 as web
except ImportError:
    import urllib.request as web

CONSOLE = "http://127.0.0.1:5620/api/import"


class BurpExtender(IBurpExtender, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        """Burp llama a esta funcion al cargar la extension."""
        self.callbacks = callbacks
        self.helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Sequence Hunter")
        callbacks.registerContextMenuFactory(self)
        callbacks.printOutput("Listo. Elige peticiones en HTTP history y usa el clic derecho.")

    def createMenuItems(self, invocation):
        """Agrega la opcion al menu del clic derecho."""
        messages = invocation.getSelectedMessages()
        menu = ArrayList()
        if messages:
            item = JMenuItem("Enviar %d a Sequence Hunter" % len(messages))
            item.addActionListener(lambda event: threading.Thread(target=self.send, args=(messages,)).start())
            menu.add(item)
        return menu

    def pack(self, message):
        """Escribe una peticion en el mismo formato que usa Burp en Save items."""
        def encoded(content):
            return base64.b64encode(self.helpers.bytesToString(content).encode("latin-1")).decode("ascii")

        info = self.helpers.analyzeRequest(message)
        response = message.getResponse()
        return ('<item><url>%s</url><method>%s</method><request base64="true">%s</request>'
                '<response base64="true">%s</response></item>') % (
            escape(info.getUrl().toString()), escape(info.getMethod()),
            encoded(message.getRequest()), encoded(response) if response else "")

    def send(self, messages):
        """Entrega las peticiones a la consola, que las convierte en un escenario."""
        body = "<items>%s</items>" % "".join([self.pack(message) for message in messages])
        request = web.Request(CONSOLE, body.encode("utf-8"), {"X-Sequence-Hunter": "1", "Content-Type": "text/xml"})
        try:
            opener = web.build_opener(web.ProxyHandler({}))
            answer = json.loads(opener.open(request, timeout=20).read().decode("utf-8"))
            self.callbacks.printOutput("Escenario creado: %s" % answer["name"])
        except Exception as error:
            self.callbacks.printError("No se pudo enviar. Comprueba que la consola este abierta. %s" % error)
