library(shiny)
library(bslib)
library(tidyverse)
library(ggiraph)
library(ggstream)
library(ggrepel)

# data we saved from our qmd files
trends <- read_csv("data/trends_severity.csv")
keyword <- read_csv("data/keyword_monthly.csv")
totals <- read_csv("data/nvd_monthly.csv")
ai_final <- read_csv("data/ai_final.csv")
vendors <- read_csv("data/vendors_clean.csv")
word_tfidf <- read_csv("data/word_tfidf.csv")

# our colors
navy <- "#2b4c7e"
orange <- "#e07b39"
light_gray <- "#d9dee5"
green <- "#286658"

# same look for every plot
my_theme <- theme_minimal(base_size = 15) +
  theme(
    plot.title = element_text(face = "bold", color = navy),
    panel.grid.minor = element_blank(),
    legend.position = "bottom"
  )

# attack types (some CVEs have 2)
attack_long <- ai_final |>
  filter(!is.na(attack_type)) |>
  separate_longer_delim(attack_type, "; ")

attack_counts <- attack_long |>
  count(attack_type, sort = TRUE)

# only types with at least 20 CVEs go in the menu
attack_choices <- attack_counts |>
  filter(n >= 20) |>
  pull(attack_type)

# attack types per month for the streamgraph
attack_month <- attack_long |>
  filter(attack_type %in% attack_choices, attack_type != "other") |>
  count(month, attack_type) |>
  complete(month, attack_type, fill = list(n = 0))

# vendors with their CVE info
vendor_data <- vendors |>
  inner_join(ai_final |> select(cve_id, title, severity, cvss_score, epss_score),
             by = "cve_id")

top_vendors <- vendors |>
  count(vendor, sort = TRUE) |>
  head(20) |>
  pull(vendor)


ui <- fluidPage(
  theme = bs_theme(bootswatch = "flatly", primary = navy),
  
  # a little css for the About page
  tags$head(tags$style(HTML(paste0("
    .about-card { background: #f7f9fc; border-left: 5px solid ", orange, ";
                  border-radius: 10px; padding: 16px 22px; margin-bottom: 18px; }
    .about-card h3 { color: ", navy, "; font-size: 22px; margin-top: 4px; }
    .stat-box { background: ", navy, "; color: white; border-radius: 10px;
                padding: 14px 18px; margin-bottom: 12px; text-align: center; }
    .stat-number { font-size: 32px; font-weight: bold; color: ", orange, "; }
  ")))),
  
  titlePanel(
    div(
      h2("AI Security Vulnerabilities", style = paste0("color:", navy, "; font-weight:bold;")),
      p("AI-related CVEs from 2023 to 2026. Data from AI Sec Watch, NVD, and MITRE.",
        style = "color:gray; font-size:16px;")
    ),
    windowTitle = "AI Security Vulnerabilities"
  ),
  
  tabsetPanel(
    
<<<<<<< HEAD
    # About
    tabPanel("About",
             br(),
             
             # banner across the top
             div(style = paste0("background: linear-gradient(90deg, ", navy, ", #3f6aa8);
                                 color: white; padding: 28px 32px; border-radius: 12px;
                                 margin-bottom: 24px;"),
                 h2(icon("shield-halved"), " Are AI tools getting less safe?",
                    style = "color: white; font-weight: bold; margin-top: 0;"),
                 p("We looked at every reported security problem (CVE) in AI software from
                    2023 to 2026, and compared it to all CVEs.",
                   style = "font-size: 18px; margin-bottom: 0;")
             ),
             
             fluidRow(
               # left side: the text
               column(8,
                      div(class = "about-card",
                          h3(icon("lightbulb"), " Why CVEs?"),
                          p("More and more companies use AI tools now, like chatbots, AI agents
                             and tools that run AI models. But these tools can have security
                             problems too. When a security problem is reported, it gets an ID
                             called a CVE. We wanted to see what AI CVEs look like from 2023 to 2026.")
                      ),
                      
                      div(class = "about-card",
                          h3(icon("circle-question"), " Our questions"),
                          tags$ol(
                            tags$li("Are AI-related vulnerabilities going up, and are they a bigger share of all CVEs?"),
                            tags$li("How serious are they?"),
                            tags$li("What kinds of attacks are they, and what words describe them?"),
                            tags$li("Which companies or products have the most?")
                          )
                      ),
                      
                      div(class = "about-card",
                          h3(icon("database"), " Our data"),
                          tags$ul(
                            tags$li(a("AI Sec Watch (version 5.0)",
                                      href = "https://zenodo.org/records/24798063", target = "_blank"),),
                            tags$li(a("National Vulnerability Database (NVD) API",
                                      href = "https://nvd.nist.gov/developers/vulnerabilities", target = "_blank"),),
                            tags$li(a("MITRE CWE Top 25",
                                      href = "https://cwe.mitre.org/top25/", target = "_blank"),)
                          )
                      ),
                      
               ),
               
               # right side: picture and credits
               column(4,
                      img(src = "ai_security.svg", width = "100%",
                          style = "border-radius: 12px; margin-bottom: 16px;"),
                      p(icon("github"), " Source code: ",
                        a("GitHub", href = "https://github.com/IsaacAguilar1-tech/SDS264_Final_Project",
                          target = "_blank"),
                        style = "margin-top: 16px;"),
                      p("By Jimale and Isaac, SDS 264, Fall 2026", style = "color:gray;")
               )
             )
=======
    # Overview tab / Intro
    tabPanel("Overview",
             br(),
             p("Authors: Jimale and Isaac"),
             br(),
             p("Introduction"),
             p("As more companies use large language models (LLMs), AI agents and Model Context Protocol (MCP) servers, attackers are finding new ways to exploit them. In this project, we investigate four main qustions:"),
             p("1. Has the number of AI-related vulnerabilities increased from 2023 to 2026?"),
             p("2, What are the most common types of AI security attacks, such as prompt injection and data extraction?"),
             p("3. How serious are AI-related vulnerabilities, and which companies or products have the most reported bugs?"),
             p("4. Do AI vulnerabilities come from new types of flaws, or classic software weaknesses on MITRE Top 25 lists?"),
             br(),
             
             p("Data Acquisition & Wranling"),
             p("We combined 7,071 AI-related CVEs from three sources: AI Sec Watch, the National Vulnerability Database (NVD), and web-scraped MITRE Top 25 Weaknesses (2023-2026). We cleaned and joined the datasets by CVE ID and CWE weakness ID, over 3,300 vendor names, and used tidytext to analyze attack descriptions."),
             p("GitHub Repository: https://github.com/IsaacAguilar1-tech/SDS264_Final_Project"),
             br(),
             
             p("What we found"),
             fluidRow(
               column(4,
                      wellPanel(
                        p("1. A real surge in 2026"),
                        p("AI vulnerabilities grew from less than 1% of all the CVEs in 2023 to 4-5% in 2026. Our independent NVD keyword search confirmed this isn't just from better tracking reports jumped nearly 5x during 2026.")
                      )
                      ),
               column(4,
                      wellPanel(
                        p("2. Agents and tools are the targets"),
                        p("Top words in prompt injection CVEs like command, agent, tool, mcp, and shell-show attackers are hijacking AI agents to run code and access local files.")
                      )
                      ),
               column(4,
                      wellPanel(
                        p("3. Classic flaws in new tech"),
                        p("Around 66% of AI CVEs with weakness IDs are on the MITRE Top 25 list, led by Server-Side Request Forgery (CWE-918) and Path Traversal (CWE-22). OpenClaw had the most reports with 675 CVEs.")
                      )
                      )
             ),
             br(),
             p("About our data"),
             p("AI Sec Watch: Gives us AI related CVEs, severity levels, EPSS attack probabilities, and AI labeled attack types. Collection started in February 2026, so ealier years have fewer records."),
             p("NVD API: Gives us official CVE descriptions and monthly totals so we can measure AI CVEs as a share of all bugs."),
             p("MITRE TOP 25: Matches each CVE's weakness ID (CWE) to MITRE's list of the most dangerous software flaws.")
>>>>>>> f26104c6efb16f6b05ec7e73b9f86ad68c78b3ee
    ),
    
    # Tab 1
    tabPanel("Trends",
             br(),
             sidebarLayout(
               sidebarPanel(
                 sliderInput("years", "Year range",
                             min = 2023, max = 2026, value = c(2023, 2026),
                             sep = "", ticks = FALSE),
                 checkboxGroupInput("severity", "Severity",
                                    choices = c("critical", "high", "medium", "low", "info"),
                                    selected = c("critical", "high", "medium", "low", "info")),
                 radioButtons("measure", "Show",
                              choices = c("Count" = "count", "Share of all CVEs" = "share"))
               ),
               mainPanel(
                 plotOutput("trend_plot", height = "500px"),
                 p("The severity filter only changes the AI Sec Watch line.
             The keyword search uses NVD descriptions, which don't have our severity labels.",
                   style = "color:gray;")
               )
             )
    ),
    
    # Tab 2
    tabPanel("Attack types",
             br(),
             sidebarLayout(
               sidebarPanel(
                 selectInput("type", "Attack type", choices = attack_choices,
                             selected = "prompt_injection"),
                 sliderInput("n_words", "Number of words", min = 5, max = 25, value = 10,
                             ticks = FALSE),
                 radioButtons("rank_by", "Rank words by",
                              choices = c("Most common" = "n", "Most specific (tf-idf)" = "tf_idf"))
               ),
               mainPanel(
                 fluidRow(
                   column(6, plotOutput("attack_plot", height = "450px")),
                   column(6, plotOutput("word_plot", height = "450px"))
                 ),
                 plotOutput("stream_plot", height = "450px"),
                 p("Attack types were labeled by an AI model in AI Sec Watch, so some may be wrong.
             Words come from the official NVD descriptions.",
                   style = "color:gray;")
               )
             )
    ),
    
    # Tab 3
    tabPanel("Vendors",
             br(),
             sidebarLayout(
               sidebarPanel(
                 selectizeInput("vendors", "Companies or products",
                                choices = top_vendors, selected = top_vendors[1:5],
                                multiple = TRUE),
                 sliderInput("min_cvss", "Minimum CVSS score",
                             min = 0, max = 10, value = 0, step = 0.5, ticks = FALSE),
                 p("Hover over a dot to see the numbers. Click it to see that tool's riskiest CVEs.")
               ),
               mainPanel(
                 fluidRow(
                   column(6, plotOutput("vendor_plot", height = "450px")),
                   column(6, girafeOutput("scatter_plot", height = "450px"))
                 ),
                 tableOutput("clicked_table"),
                 p("A company with more CVEs is not always less safe.
             Popular tools have more people looking for bugs.",
                   style = "color:gray;")
               )
             )
    ),
    
    # Tab 4
    tabPanel("MITRE Top 25",
             br(),
             sidebarLayout(
               sidebarPanel(
                 selectInput("mitre_year", "Year",
                             choices = c("All years", "2023", "2024", "2025", "2026"),
                             selected = "All years"),
                 p("66.4% of AI CVEs with a weakness ID match MITRE's Top 25 most dangerous software weaknesses for that year.")
               ),
               mainPanel(
                 plotOutput("mitre_plot", height = "420px"),
                 br(),
                 p("Most common MITRE Top 25 weaknesses found in AI vulnerabilities:"),
                 tableOutput("mitre_table")
               )
             )
             ),
    
    # Conclusion tab
    tabPanel("Conclusion",
             br(),
             p("Key Takeaways"),
             p("1. Rapid Growth is real: AI related vulnerabilities jumped sharply in 2026, rising from under 1% of all CVEs in 2023 to about 4-5% in 2026. Validating against raw NVD descriptions confirmed this surge is real."),
             p("2. AI Agents Expanded the Attack Surface: Prompt injection and command execution are no longer about chatbot text-attackers are exploiting MCP servers, file-access tools, and agent workflows to run code and local systems."),
             p("3. Volume Does not equal higher risk: While OpenClaw had the highest number of reported CVEs (675), tools like Flowise and Langflow carried much higher average severity scores and real-world exploitation probabilities (EPSS)"),
             p("4. Old bugs in new tech: two out of three (66.4%) of AI vulnerabilities with weakness IDs stem from MITRE Top 25 flaws like Server-Side Request Forgery (CWE-918) and Path Traversal (CWE-22), showing that basic web and file security practices remain critical."),
             br(),
             p("Limitations"),
             p("Because AI Sec Watch didn't start actively collecting data until February 2026, earlier years likely undercount the true number of AI bugs. Also, the attack types were labeled by an AI model, so some categories aren't 100% perfect, and popular open-source tools naturally get tested more than private ones."),
             br(),
             p("Future Directions"),
             p("If we kept working on this project, we would look at how fast companies actually fix these bugs after they are reported, update our keyword search as new AI agent tools come out, and compare open-source vs closed-source AI products.")
             )
  )
)


server <- function(input, output) {
  
  # ---- Tab 1 ----
  output$trend_plot <- renderPlot({
    validate(need(length(input$severity) > 0, "Pick at least one severity."))
    
    ai_month <- trends |>
      filter(severity %in% input$severity) |>
      group_by(month) |>
      summarize(ai_cves = sum(ai_cves))
    
    plot_data <- totals |>
      left_join(ai_month, by = "month") |>
      left_join(keyword, by = "month") |>
      mutate(ai_cves = replace_na(ai_cves, 0)) |>
      filter(year(month) >= input$years[1], year(month) <= input$years[2])
    
    if (input$measure == "share") {
      plot_data <- plot_data |>
        mutate(ai_cves = ai_cves / total_cves,
               keyword_ai = keyword_ai / total_cves)
    }
    
    p <- plot_data |>
      select(month, `AI Sec Watch` = ai_cves, `Keyword search` = keyword_ai) |>
      pivot_longer(-month, names_to = "method", values_to = "value") |>
      ggplot(aes(x = month, y = value, color = method)) +
      geom_line(linewidth = 1.3) +
      scale_color_manual(values = c("AI Sec Watch" = navy, "Keyword search" = orange)) +
      my_theme +
      labs(x = NULL, color = NULL, title = "AI-related vulnerabilities per month")
    
    # only show this line if 2026 is in the range
    if (input$years[2] >= 2026) {
      p <- p +
        geom_vline(xintercept = as.Date("2026-02-01"),
                   linetype = "dashed", color = "gray60") +
        annotate("text", x = as.Date("2026-02-01"), y = Inf,
                 vjust = 1.5, hjust = 1.05,
                 label = "AI Sec Watch starts collecting", color = "gray45")
    }
    
    if (input$measure == "share") {
      p + scale_y_continuous(labels = scales::percent) + labs(y = "Share of all CVEs")
    } else {
      p + labs(y = "Number of CVEs")
    }
  })
  
  # ---- Tab 2 ----
  output$attack_plot <- renderPlot({
    attack_counts |>
      mutate(picked = attack_type == input$type) |>
      ggplot(aes(x = n, y = fct_reorder(attack_type, n), fill = picked)) +
      geom_col() +
      scale_fill_manual(values = c("TRUE" = orange, "FALSE" = light_gray),
                        guide = "none") +
      my_theme +
      labs(x = "Number of CVEs", y = NULL, title = "CVEs by attack type")
  })
  
  output$word_plot <- renderPlot({
    word_tfidf |>
      filter(attack_type == input$type) |>
      slice_max(.data[[input$rank_by]], n = input$n_words, with_ties = FALSE) |>
      ggplot(aes(x = .data[[input$rank_by]],
                 y = fct_reorder(word, .data[[input$rank_by]]))) +
      geom_col(fill = navy) +
      my_theme +
      labs(x = if (input$rank_by == "n") "Count" else "tf-idf",
           y = NULL,
           title = paste("Top words for", input$type))
  })
  
  output$stream_plot <- renderPlot({
    # every type gets a color, but only the picked one is bright
    types <- sort(unique(attack_month$attack_type))
    colors <- scales::viridis_pal(option = "D", end = 0.9)(length(types))
    names(colors) <- types
    others <- names(colors) != input$type
    colors[others] <- scales::alpha(colors[others], 0.25)
    
    ggplot(attack_month, aes(x = month, y = n, fill = attack_type)) +
      geom_stream() +
      scale_fill_manual(values = colors) +
      my_theme +
      theme(axis.text.y = element_blank(), panel.grid.major.y = element_blank()) +
      labs(x = NULL, y = NULL, fill = NULL,
           title = "Attack types over time (without \"other\")",
           subtitle = "Thicker means more CVEs that month. The picked type is bright.")
  })
  
  # ---- Tab 3 ----
  picked_vendors <- reactive({
    validate(need(length(input$vendors) > 0, "Pick at least one company or product."))
    
    vendor_data |>
      filter(vendor %in% input$vendors) |>
      filter(cvss_score >= input$min_cvss | (input$min_cvss == 0 & is.na(cvss_score)))
  })
  
  # one row per tool, only CVEs that have both scores (EPSS 0 means not scored)
  vendor_summary <- reactive({
    picked_vendors() |>
      filter(!is.na(cvss_score), epss_score > 0) |>
      group_by(vendor) |>
      summarize(
        n = n(),
        avg_cvss = mean(cvss_score),
        pct_risky = mean(epss_score > 0.01)
      ) |>
      mutate(tip = paste0(vendor,
                          "\n", n, " CVEs with scores",
                          "\nAverage CVSS: ", round(avg_cvss, 1),
                          "\nOver 1% chance of attack: ", scales::percent(pct_risky, accuracy = 1)))
  })
  
  output$vendor_plot <- renderPlot({
    picked_vendors() |>
      count(vendor) |>
      ggplot(aes(x = n, y = fct_reorder(vendor, n))) +
      geom_col(fill = navy) +
      my_theme +
      labs(x = "Number of CVEs", y = NULL, title = "CVEs per company or product")
  })
  
  output$scatter_plot <- renderGirafe({
    p <- vendor_summary() |>
      ggplot(aes(x = avg_cvss, y = pct_risky)) +
      geom_point_interactive(aes(size = n, tooltip = tip, data_id = vendor),
                             color = orange, alpha = 0.8) +
      geom_text_repel(aes(label = vendor), size = 4.5, color = navy) +
      scale_y_continuous(labels = scales::percent) +
      scale_size(range = c(4, 14), guide = "none") +
      my_theme +
      labs(x = "Average CVSS score (how severe)",
           y = "CVEs with over 1% chance of attack",
           title = "How risky is each tool?",
           subtitle = "Bigger dot = more CVEs. Top right = most risky.")
    
    girafe(ggobj = p, width_svg = 7, height_svg = 5.5,
           options = list(opts_selection(type = "single"),
                          opts_hover(css = "stroke:black;stroke-width:2px;")))
  })
  
  output$clicked_table <- renderTable({
    req(input$scatter_plot_selected)
    
    picked_vendors() |>
      filter(vendor %in% input$scatter_plot_selected,
             !is.na(cvss_score), epss_score > 0) |>
      arrange(desc(epss_score)) |>
      head(10) |>
      mutate(epss_score = scales::percent(epss_score, accuracy = 0.1)) |>
      select(cve_id, vendor, title, severity, cvss_score, epss_score)
  })
  
  # MITRE Top 25 plot
  output$mitre_plot <- renderPlot({
    df <- ai_final |>
      filter(!is.na(top25_cwe))
    if (input$mitre_year != "All years") {
      df <- df |> 
        filter(year == input$mitre_year)
    }
    
    df |> 
      count(top25_cwe, sort = TRUE) |> 
      head(10) |> 
      ggplot(aes(x = n, y = fct_reorder(top25_cwe, n))) +
      geom_col(fill = green) +
      labs(
        x = "Number of AI CVEs",
        y = NULL,
        title = "Top 10 MITRE Top 25 weaknesses in AI CVEs"
      ) +
      my_theme
  })
  
}

shinyApp(ui, server)