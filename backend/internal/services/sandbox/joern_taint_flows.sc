// AICR interprocedural taint-flow export for Joern (joern --script).
// Emits candidate Source -> Sink flows as JSON; every flow is a CANDIDATE
// that AICR's Analyzer and blind Confirmer must still verify.
//
// Params: inputPath (repository root), outFile (JSON destination),
//         maxFlows (cap per category).

import io.shiftleft.codepropertygraph.generated.nodes.CfgNode

def aicrEsc(s: String): String = {
  val b = new StringBuilder
  s.foreach {
    case '"'  => b.append("\\\"")
    case '\\' => b.append("\\\\")
    case '\n' => b.append("\\n")
    case '\r' => b.append("\\r")
    case '\t' => b.append("\\t")
    case c if c < ' ' => b.append(f"\\u${c.toInt}%04x")
    case c => b.append(c)
  }
  b.toString
}

def aicrNode(n: CfgNode): String = {
  val code = Option(n.code).getOrElse("").take(300)
  val line = n.lineNumber.map(_.toString).getOrElse("0")
  val method = scala.util.Try(n.method.name).getOrElse("")
  val file = scala.util.Try(n.method.filename).getOrElse("")
  s"""{"code":"${aicrEsc(code)}","file":"${aicrEsc(file)}","line":$line,"method":"${aicrEsc(method)}"}"""
}

@main def exec(inputPath: String, outFile: String, maxFlows: Int = 200) = {
  importCode(inputPath)

  val sources: List[CfgNode] =
    cpg.call.name("getParameter|getParameterValues|getParameterMap|getHeader|getHeaders|getQueryString|getInputStream|getReader|getCookies|getPathInfo|getRequestURI|getPart|getParts").l ++
    cpg.method.where(_.annotation.name(".*Mapping|GET|POST|PUT|DELETE|PATCH|Path")).parameter
      .where(_.annotation.name("RequestParam|PathVariable|RequestBody|RequestHeader|CookieValue|ModelAttribute|QueryParam|PathParam|FormParam|HeaderParam")).l ++
    cpg.call.code("(req|request|ctx)\\.(query|body|params|headers|cookies|files)(\\W.*)?").l ++
    cpg.call.code("request\\.(args|form|values|json|data|cookies|headers|files|GET|POST|body|query_params)(\\W.*)?").l ++
    cpg.identifier.name("_GET|_POST|_REQUEST|_COOKIE|_FILES").l

  def args(calls: List[io.shiftleft.codepropertygraph.generated.nodes.Call]): List[CfgNode] =
    calls.flatMap(_.argument.l).filter(_.argumentIndex >= 1)

  val sinks: List[(String, List[CfgNode])] = List(
    "sql_injection" -> args(
      cpg.call.name("executeQuery|executeUpdate|executeLargeUpdate|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForList|queryForObject|queryForMap|queryForRowSet|batchUpdate|whereRaw|selectRaw|orderByRaw|havingRaw|unprepared|mysqli_query|mysql_query|pg_query|executemany|executescript").l ++
      cpg.call.code("(cursor|conn|connection|db|session|stmt|statement|jdbcTemplate|\\w*[Jj]dbc\\w*)\\.(execute|query|raw|update)\\(.*").l),
    "command_injection" -> args(
      cpg.call.name("exec|execSync|spawn|spawnSync|execFile|execFileSync|system|popen|shell_exec|passthru|proc_open").l ++
      cpg.call.methodFullName("java\\.lang\\.ProcessBuilder\\.<init>.*").l ++
      cpg.call.code("(subprocess\\.(call|run|Popen|check_output|check_call)|os\\.(system|popen))\\(.*").l),
    "path_traversal" -> args(
      cpg.call.methodFullName("java\\.io\\.(File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)\\.<init>.*").l ++
      cpg.call.name("readFile|readFileSync|writeFile|writeFileSync|createReadStream|createWriteStream|sendFile|unlink|unlinkSync|file_get_contents|file_put_contents|fopen|readfile").l ++
      cpg.call.code("(Paths\\.get|Path\\.of|Files\\.(readAllBytes|readString|newInputStream|newBufferedReader|write|delete|copy|move)|open)\\(.*").l),
    "ssrf" -> args(
      cpg.call.methodFullName("java\\.net\\.URL\\.<init>.*").l ++
      cpg.call.name("getForObject|getForEntity|postForObject|postForEntity|exchange|urlopen|curl_init|curl_setopt").l ++
      cpg.call.code("(fetch|axios(\\.\\w+)?|requests\\.(get|post|put|delete|request)|httpx\\.(get|post)|http\\.(get|request))\\(.*").l),
    "deserialization" -> args(
      cpg.call.name("readObject|readUnshared|fromXML|unserialize").l ++
      cpg.call.code("(pickle|cPickle|marshal|yaml)\\.(load|loads|unsafe_load)\\(.*").l),
    "xss" -> args(
      cpg.call.code(".*getWriter\\(\\)\\.(print|println|write)\\(.*").l ++
      cpg.call.code("(res|response)\\.(send|write|end)\\(.*").l ++
      cpg.call.name("render_template_string").l)
  )

  // Passed explicitly: the console predef may or may not provide one, and a
  // second implicit would be ambiguous.
  val aicrContext = io.joern.dataflowengineoss.queryengine.EngineContext()
  val out = new StringBuilder("[")
  var first = true
  sinks.foreach { case (category, sinkNodes) =>
    if (sinkNodes.nonEmpty && sources.nonEmpty) {
      sinkNodes.reachableByFlows(sources)(using aicrContext).take(maxFlows).foreach { path =>
        val elements = path.elements
        if (elements.nonEmpty) {
          if (!first) out.append(",")
          first = false
          out.append(s"""{"category":"$category","path":[""")
          out.append(elements.map(aicrNode).mkString(","))
          out.append("]}")
        }
      }
    }
  }
  out.append("]")
  val writer = new java.io.PrintWriter(outFile, "UTF-8")
  try writer.write(out.toString) finally writer.close()
}
