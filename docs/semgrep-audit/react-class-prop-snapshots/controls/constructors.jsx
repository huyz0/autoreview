import React, { Component as ReactComponent } from 'react';

export class ConstructorParam extends ReactComponent {
  constructor(incoming) {
    super(incoming);
    this.state = { display: incoming.title };
  }

  render() {
    return <h2>{this.state.display}</h2>;
  }
}

export class ConstructorThis extends React.Component {
  constructor(props) {
    super(props);
    this.state = { display: this.props.subtitle };
  }

  render() {
    return <p>{this.state.display}</p>;
  }
}
