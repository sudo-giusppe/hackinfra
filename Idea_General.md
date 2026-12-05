# Idea general

## Problema

Los modelos de inteligencia artificial actuales escriben código medianamente complejo y buscan
bugs con paciencia. Hace poco se identificaron miles de bugs en una pieza tan esencial como el
kernel de Linux. Actores maliciosos con acceso masivo a IA (estados agresivos, grandes grupos)
pueden usar esa misma capacidad. Los servidores expuestos a internet acumulan vulnerabilidades
que permiten escalar privilegios o alcanzar datos, assets, sistemas de pago y ERPs.

## Propuesta

Una plataforma white hat, ofrecida como servicio a empresas, que audita continuamente sus
servidores expuestos, confirma vulnerabilidades, desarrolla la solución y la propone para
aprobación. El sistema vive en la plataforma; la empresa decide qué se aplica.

### Componentes

1. **Motor de análisis.** Por cada servidor, prueba puerto por puerto las vulnerabilidades del
   corpus (dashboards de administración, endpoints inseguros, bugs de escalamiento). También
   dedica tiempo de inferencia a descubrir y explotar vulnerabilidades nuevas en tiempo real.

2. **MicroVM aislada.** Cuando una vulnerabilidad es factible, se levanta una microVM con los
   ajustes precisos: red restringida para contactar solo al servidor objetivo y a los sistemas
   necesarios, y un proxy que aloja las herramientas del agente y comunica con el proveedor de
   inferencia. El agente recibe la vulnerabilidad, explota, confirma el impacto y **desarrolla y
   valida la corrección dentro de la microVM**, sin tocar el servidor de producción.

3. **Reporte y evidencia.** Hechos logrados, solución propuesta, artefactos usados (scripts,
   servicios, keys) y log de auditoría completo.

4. **Plataforma de aprobación.** Presenta el hallazgo y la solución propuesta al equipo de TI de
   la empresa. TI aprueba o rechaza; la aprobación habilita la aplicación del parche y dispara
   las notificaciones según la criticidad del servidor.

## Restricciones de diseño

- **Inferencia fija y compartida.** La capacidad total de tokens/segundo es fija y no se amplía
  durante el período evaluado. Se reparte entre todas las investigaciones. Ningún proveedor
  resiste solo el volumen; se usan varios y cualquiera puede quedar no disponible por períodos
  de hasta una hora.
- **Presupuesto por criticidad.** Cada investigación tiene un máximo de tokens que crece con la
  criticidad del servidor: más crítico, más inferencia.
- **Escala por cliente.** La cantidad de servidores e investigaciones depende del inventario de
  cada empresa; la plataforma no asume un tamaño fijo.
- **Hub entre agentes.** Mensajes globales y directos entre agentes para compartir soluciones.
  Los hallazgos se reutilizan en investigaciones posteriores, incluso después de que termine el
  agente que los produjo. La información compartida puede ser incorrecta o envenenada: debe
  validarse antes de usarse.
- **Trazabilidad.** Todo hallazgo confirmado deja evidencia auditable y se notifica a TI en los
  plazos que exija su criticidad.
